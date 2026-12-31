// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;

namespace HyperWatch.GatewayOwner
{
    // Historical ciphertext metadata only. No plaintext key or Windows account
    // credential, record reconstruction,
    // decryption, native effect, present stop or launch authority is returned.
    internal sealed class GatewayRuntimeKeyEnvelope
    {
        private readonly byte[] header,cipher,envelope;
        internal readonly string Installation,Operation,Machine,Owner,Profile,Commit,Tree,Bundle,OriginalRecordSha256,Generation,Sha256;
        internal readonly long OriginalRevision;
        private GatewayRuntimeKeyEnvelope(byte[] source)
        {
            if(source==null || source.Length<40 || source.Length>GatewayInitializationKeyEnvelope.MaximumBytes)throw new OwnerFailure("GW_RUNTIME_KEY_BOUNDS");
            envelope=(byte[])source.Clone();Sha256=GatewayImportAttemptPlan.Hash(envelope);
            using(MemoryStream s=new MemoryStream(envelope,false))using(BinaryReader r=new BinaryReader(s))
            {
                int size=r.ReadInt32();if(size<1 || size>4096 || size>s.Length-s.Position-36)throw new OwnerFailure("GW_RUNTIME_KEY_BOUNDS");header=r.ReadBytes(size);
                int count=r.ReadInt32();if(count<1 || count>GatewayInitializationKeyEnvelope.MaximumCipherBytes || count!=s.Length-s.Position-32)throw new OwnerFailure("GW_RUNTIME_KEY_BOUNDS");cipher=r.ReadBytes(count);byte[] digest=r.ReadBytes(32);
                using(SHA256 h=SHA256.Create())if(!GatewayImportAttemptLog.Equal(digest,h.ComputeHash(envelope,0,envelope.Length-32)))throw new OwnerFailure("GW_RUNTIME_KEY_INTEGRITY");
            }
            using(MemoryStream s=new MemoryStream(header,false))using(BinaryReader r=new BinaryReader(s))
            {
                Version(r,0x48574b31);int size=r.ReadInt32();if(size<1 || size>2048 || size>s.Length-s.Position)throw new OwnerFailure("GW_RUNTIME_KEY_BOUNDS");byte[] anchor=r.ReadBytes(size);
                Generation=Text(r,36);GatewayImportAttemptPlan.Uuid(Generation);if(s.Position!=s.Length)throw new OwnerFailure("GW_RUNTIME_KEY_FORMAT");
                using(MemoryStream a=new MemoryStream(anchor,false))using(BinaryReader ar=new BinaryReader(a))
                {
                    Version(ar,0x48574931);OriginalRevision=ar.ReadInt64();if(OriginalRevision<0 || OriginalRevision==Int64.MaxValue)throw new OwnerFailure("GW_RUNTIME_KEY_REVISION");
                    Installation=Text(ar,36);Operation=Text(ar,36);Machine=Text(ar,128);Owner=Text(ar,128);Profile=Text(ar,1024);Commit=Text(ar,40);Tree=Text(ar,40);Bundle=Text(ar,64);OriginalRecordSha256=Text(ar,64);
                    if(a.Position!=a.Length)throw new OwnerFailure("GW_RUNTIME_KEY_FORMAT");
                }
                OwnerBinding binding=new OwnerBinding(Installation,Owner,Commit,Tree,Bundle);GatewayImportAttemptPlan.Uuid(Operation);GatewayBundleManifest.Digest(OriginalRecordSha256);
                SecurityIdentifier sid=new SecurityIdentifier(Machine);if(sid.Value!=Machine || sid.Value!=new SecurityIdentifier(Owner).AccountDomainSid.Value || Machine.Split('-').Length!=7)throw new OwnerFailure("GW_RUNTIME_KEY_OWNER");
                GatewayPath.AssertAbsolute(Profile);if(!String.Equals(Path.GetFileName(Profile),binding.AccountName,StringComparison.OrdinalIgnoreCase))throw new OwnerFailure("GW_RUNTIME_KEY_PROFILE");
            }
            if(!GatewayImportAttemptLog.Equal(header,CanonicalHeader()))throw new OwnerFailure("GW_RUNTIME_KEY_FORMAT");
        }
        internal static GatewayRuntimeKeyEnvelope Read(byte[] source)
        {try{return new GatewayRuntimeKeyEnvelope(source);}catch{throw new OwnerFailure("GW_RUNTIME_KEY_REJECTED");}}
        private static void Version(BinaryReader r,int magic)
        {if(r.ReadInt32()!=magic || r.ReadInt32()!=1 || Text(r,5)!="1.3.7" || r.ReadInt32()!=9)throw new OwnerFailure("GW_RUNTIME_KEY_FORMAT");}
        private static string Text(BinaryReader r,int maximum)
        {
            // BinaryWriter's canonical 7-bit UTF-8 length, bounded BEFORE read.
            int first=r.ReadByte(),count=first&127;if((first&128)!=0){int second=r.ReadByte();if((second&128)!=0 || second==0)throw new OwnerFailure("GW_RUNTIME_KEY_FORMAT");count|=second<<7;}
            if(count<1 || count>maximum || count>r.BaseStream.Length-r.BaseStream.Position)throw new OwnerFailure("GW_RUNTIME_KEY_BOUNDS");
            return new UTF8Encoding(false,true).GetString(r.ReadBytes(count));
        }
        private byte[] CanonicalHeader()
        {
            using(MemoryStream a=new MemoryStream())using(BinaryWriter aw=new BinaryWriter(a,new UTF8Encoding(false,true)))
            using(MemoryStream h=new MemoryStream())using(BinaryWriter hw=new BinaryWriter(h,new UTF8Encoding(false,true)))
            {
                aw.Write(0x48574931);aw.Write(1);aw.Write("1.3.7");aw.Write(9);aw.Write(OriginalRevision);foreach(string field in new string[]{Installation,Operation,Machine,Owner,Profile,Commit,Tree,Bundle,OriginalRecordSha256})aw.Write(field);aw.Flush();
                hw.Write(0x48574b31);hw.Write(1);hw.Write("1.3.7");hw.Write(9);hw.Write(checked((int)a.Length));hw.Write(a.ToArray());hw.Write(Generation);hw.Flush();return h.ToArray();
            }
        }
        internal string Name{get{return Installation+"."+Generation+".key";}}
        internal byte[] Bytes(){return (byte[])envelope.Clone();}
        internal byte[] Cipher(){return (byte[])cipher.Clone();}
        internal byte[] Entropy()
        {using(MemoryStream s=new MemoryStream()){byte[] purpose=Encoding.ASCII.GetBytes("HyperWatch/JSON-auth-key/1.3.7/schema9\0");s.Write(purpose,0,purpose.Length);s.Write(header,0,header.Length);using(SHA256 h=SHA256.Create())return h.ComputeHash(s.ToArray());}}
        // Caller must FIRST authenticate the sealed witness/current projection.
        // This comparison itself grants no capability and decrypts nothing.
        internal void AssertHistoricalBinding(GatewayCommittedRecord authenticated,GatewayRecord actual)
        {
            if(authenticated==null || actual==null)throw new OwnerFailure("GW_RUNTIME_KEY_BINDING");string[] f=authenticated.Fields();
            if(Sha256!=f[19] || Generation!=f[20] || Installation!=f[0] || Operation!=f[1] || Commit!=f[2] || Tree!=f[3] || Machine!=f[5] || Owner!=f[6] || Bundle!=f[24] || OriginalRevision!=authenticated.Revision-1 || Profile!=actual.Profile || actual.InstallationId!=Installation || actual.SourceCommit!=Commit || actual.SourceTree!=Tree || actual.MachineSid!=Machine || actual.OwnerSid!=Owner || actual.BundleSha256!=Bundle || GatewayRuntimeProjection.Hash(actual,authenticated.Revision)!=authenticated.MainHash)throw new OwnerFailure("GW_RUNTIME_KEY_BINDING");
        }
    }
    internal sealed class GatewayRuntimeKeyCopyPlan
    {
        internal readonly GatewayInitializationKeyPlan Source;internal readonly GatewayRuntimeKeyEnvelope Envelope;
        internal GatewayRuntimeKeyCopyPlan(GatewayRecord actualPending,string generation,byte[] exactEncryptedEnvelope)
        {
            Source=new GatewayInitializationKeyPlan(actualPending,generation);Envelope=GatewayRuntimeKeyEnvelope.Read(exactEncryptedEnvelope);
            // The old pending-only codec still proves the exact original record.
            byte[] cipher=GatewayInitializationKeyEnvelope.Decode(Source,Envelope.Bytes());Array.Clear(cipher,0,cipher.Length);
        }
    }
    internal static class GatewayRuntimeKeyNamespace
    {
        internal static void Assert(string[] entries,string name,int expected)
        {
            if(entries==null || expected<0 || expected>2 || entries.Length!=expected)throw new OwnerFailure("GW_RUNTIME_KEY_NAMESPACE");bool leaf=false,held=false;
            foreach(string item in entries){if(item==GatewayRuntimeKeyFiles.LockName && !held)held=true;else if(name!=null && item==name && !leaf)leaf=true;else throw new OwnerFailure("GW_RUNTIME_KEY_NAMESPACE");}
            if((expected>0 && !held) || (expected==2 && !leaf) || (expected<2 && leaf))throw new OwnerFailure("GW_RUNTIME_KEY_NAMESPACE");
        }
    }
    internal interface IRuntimeKeyCopyBackend : IDisposable
    {void AssertSource(GatewayRuntimeKeyCopyPlan plan);Stream CreateNew(GatewayRuntimeKeyCopyPlan plan);void Flush();void Verify(GatewayRuntimeKeyCopyPlan plan,byte[] expected);}
    internal sealed class GatewayRuntimeKeyCopy : IDisposable
    {
        private readonly object gate=new object();private readonly GatewayRuntimeKeyCopyPlan plan;private readonly IRuntimeKeyCopyBackend backend;private bool used,closed;private string state="new";
        internal GatewayRuntimeKeyCopy(GatewayRuntimeKeyCopyPlan metadata,IRuntimeKeyCopyBackend retained)
        {if(metadata==null || retained==null)throw new OwnerFailure("GW_RUNTIME_KEY_ARGUMENT");plan=metadata;backend=retained;}
        internal string State{get{lock(gate)return state;}}
        internal void Prepare()
        {
            lock(gate)
            {
                if(used || closed)throw new OwnerFailure("GW_RUNTIME_KEY_USED");used=true;
                try
                {
                    backend.AssertSource(plan);Stream output=backend.CreateNew(plan);if(output==null || !output.CanSeek || !output.CanWrite || output.Length!=0 || output.Position!=0)throw new OwnerFailure("GW_RUNTIME_KEY_FRESH");
                    byte[] copy=plan.Envelope.Bytes();output.Write(copy,0,copy.Length);backend.Flush();backend.Verify(plan,plan.Envelope.Bytes());backend.AssertSource(plan);backend.Verify(plan,plan.Envelope.Bytes());state="ready";
                }
                catch{state="blocked";throw new OwnerFailure("GW_RUNTIME_KEY_COPY_BLOCKED");}
            }
        }
        internal void AssertReady()
        {
            lock(gate)
            {
                try{if(closed || state!="ready")throw new OwnerFailure("GW_RUNTIME_KEY_NOT_READY");backend.AssertSource(plan);backend.Verify(plan,plan.Envelope.Bytes());backend.AssertSource(plan);}
                catch{if(!closed)state="blocked";throw new OwnerFailure("GW_RUNTIME_KEY_COPY_REJECTED");}
            }
        }
        public void Dispose(){lock(gate){if(closed)return;state="closing";backend.Dispose();closed=true;state="closed";}}
    }
}
