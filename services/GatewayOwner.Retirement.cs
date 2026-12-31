// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using System.Security.AccessControl;
using System.Security.Cryptography;

namespace HyperWatch.GatewayOwner
{
    // A read-only model of FIVE evidence leaves only. Separate native
    // execution supplies finite effects; this model grants none.
    internal static class GatewayRetirementFormat
    {
        internal const int Leaves=5,MaximumJournal=196608;
        internal static byte[] Digest(byte[] bytes){using(SHA256 h=SHA256.Create())return h.ComputeHash(bytes);}
        internal static void Hex(string value){if(!System.Text.RegularExpressions.Regex.IsMatch(value??"","\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_RETIRE_FORMAT");}
        internal static string Text(BinaryReader r)
        {int n=r.ReadByte();if(n<1 || n>127 || n>r.BaseStream.Length-r.BaseStream.Position)throw new OwnerFailure("GW_RETIRE_BOUNDS");byte[] b=r.ReadBytes(n);foreach(byte v in b)if(v>127)throw new OwnerFailure("GW_RETIRE_FORMAT");return Encoding.ASCII.GetString(b);}
        internal static byte[] Bytes(BinaryReader r,int bound)
        {int n=r.ReadInt32();if(n<1 || n>bound || n>r.BaseStream.Length-r.BaseStream.Position)throw new OwnerFailure("GW_RETIRE_BOUNDS");return r.ReadBytes(n);}
        internal static void Bytes(BinaryWriter w,byte[] b){w.Write(b.Length);w.Write(b);}
        internal static void Hash(BinaryWriter w,string value){Hex(value);for(int i=0;i<32;i++)w.Write(Convert.ToByte(value.Substring(i*2,2),16));}
        internal static string Hash(BinaryReader r){byte[] b=r.ReadBytes(32);if(b.Length!=32)throw new OwnerFailure("GW_RETIRE_BOUNDS");return BitConverter.ToString(b).Replace("-","").ToLowerInvariant();}
        internal static string Acl(byte[] bytes,bool directory)
        {if(bytes==null || bytes.Length<1 || bytes.Length>4096)throw new OwnerFailure("GW_RETIRE_ACL");GatewayPathCustody.AssertPrivate(bytes,directory);if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_RETIRE_ACL");return GatewayImportAttemptPlan.Hash(bytes);}
        internal static int Bound(int slot)
        {switch(slot){case 0:return GatewayImportOriginImage.MaximumBytes;case 1:return GatewayImportAttemptLog.MaximumBytes;case 2:return GatewayInitializationKeyEnvelope.MaximumBytes;case 3:return GatewayImportTransition.MaximumBytes;case 4:return GatewayImportTransition.MaximumBytes-64;default:throw new OwnerFailure("GW_RETIRE_SLOT");}}
        internal static string LockName(int slot)
        {switch(slot){case 0:return ".origin.lock";case 1:return ".attempt.lock";case 2:return ".key.lock";case 3:return ".transition.lock";case 4:return ".publication.lock";default:throw new OwnerFailure("GW_RETIRE_SLOT");}}
        internal static string Name(int slot,GatewayCommittedRecord witness)
        {string[] f=witness.Fields();string prefix=f[0]+"."+(slot==2?f[20]:f[1]);switch(slot){case 0:return prefix+".origin";case 1:return prefix+".attempt";case 2:return prefix+".key";case 3:return prefix+".transition";case 4:return prefix+".authorized";default:throw new OwnerFailure("GW_RETIRE_SLOT");}}
    }
    internal sealed class GatewayRetirementEntry
    {
        internal readonly string Root,RootAcl,Lock,LockAcl,File,FileAcl,Sha256;internal readonly long Length;
        internal GatewayRetirementEntry(string root,string rootAcl,string heldLock,string lockAcl,string file,string fileAcl,string hash,long length,int slot)
        {foreach(string id in new string[]{root,heldLock,file})GatewayObjectIdentity.Assert(id);foreach(string h in new string[]{rootAcl,lockAcl,fileAcl,hash})GatewayRetirementFormat.Hex(h);if(length<1 || length>GatewayRetirementFormat.Bound(slot))throw new OwnerFailure("GW_RETIRE_BOUNDS");Root=root;RootAcl=rootAcl;Lock=heldLock;LockAcl=lockAcl;File=file;FileAcl=fileAcl;Sha256=hash;Length=length;}
        internal void Encode(BinaryWriter w){w.Write(Root);w.Write(Lock);w.Write(File);foreach(string h in new string[]{RootAcl,LockAcl,FileAcl,Sha256})GatewayRetirementFormat.Hash(w,h);w.Write(Length);}
        internal static GatewayRetirementEntry Decode(BinaryReader r,int slot)
        {string root=GatewayRetirementFormat.Text(r),held=GatewayRetirementFormat.Text(r),file=GatewayRetirementFormat.Text(r);string a=GatewayRetirementFormat.Hash(r),b=GatewayRetirementFormat.Hash(r),c=GatewayRetirementFormat.Hash(r),h=GatewayRetirementFormat.Hash(r);return new GatewayRetirementEntry(root,a,held,b,file,c,h,r.ReadInt64(),slot);}
        internal void AssertSame(GatewayRetirementEntry other)
        {if(other==null || Root!=other.Root || RootAcl!=other.RootAcl || Lock!=other.Lock || LockAcl!=other.LockAcl || File!=other.File || FileAcl!=other.FileAcl || Sha256!=other.Sha256 || Length!=other.Length)throw new OwnerFailure("GW_RETIRE_DRIFT");}
    }
    // Backend observations are NOT native custody credentials. A future native
    // capture must measure no-follow, single-link objects and exact namespaces.
    // Error2 alone represents a known missing LEAF; path3/denial stay unknown.
    internal sealed class GatewayRetirementObservation
    {
        internal readonly int Slot,MissingError;internal readonly GatewayRetirementEntry Entry;
        internal readonly string Root,RootAcl,Lock,LockAcl;private readonly byte[] bytes;private readonly string[] names;
        internal byte[] Bytes{get{return bytes==null?null:(byte[])bytes.Clone();}}
        internal GatewayRetirementObservation(int slot,string root,byte[] rootAcl,string heldLock,byte[] lockAcl,long lockLength,string file,byte[] fileAcl,byte[] value,int missingError,string[] namespaceNames)
        {
            GatewayRetirementFormat.Bound(slot);GatewayObjectIdentity.Assert(root);GatewayObjectIdentity.Assert(heldLock);if(lockLength!=0 || namespaceNames==null || namespaceNames.Length>2)throw new OwnerFailure("GW_RETIRE_NAMESPACE");
            Slot=slot;Root=root;RootAcl=GatewayRetirementFormat.Acl(rootAcl,true);Lock=heldLock;LockAcl=GatewayRetirementFormat.Acl(lockAcl,false);MissingError=missingError;names=(string[])namespaceNames.Clone();
            if(value!=null){if(missingError!=0 || value.Length<1 || value.Length>GatewayRetirementFormat.Bound(slot))throw new OwnerFailure("GW_RETIRE_BOUNDS");bytes=(byte[])value.Clone();Entry=new GatewayRetirementEntry(root,RootAcl,heldLock,LockAcl,file,GatewayRetirementFormat.Acl(fileAcl,false),GatewayImportAttemptPlan.Hash(bytes),bytes.Length,slot);}
            else if(file!=null || fileAcl!=null)throw new OwnerFailure("GW_RETIRE_ABSENCE");
        }
        internal void AssertNamespace(GatewayCommittedRecord witness)
        {
            if(Entry==null && MissingError!=2)throw new OwnerFailure("GW_RETIRE_ABSENCE");if(names.Length!=(Entry==null?1:2))throw new OwnerFailure("GW_RETIRE_NAMESPACE");
            bool locked=false,leaf=false;foreach(string name in names){if(name==GatewayRetirementFormat.LockName(Slot) && !locked)locked=true;else if(Entry!=null && name==GatewayRetirementFormat.Name(Slot,witness) && !leaf)leaf=true;else throw new OwnerFailure("GW_RETIRE_NAMESPACE");}if(!locked || (Entry!=null && !leaf))throw new OwnerFailure("GW_RETIRE_NAMESPACE");
        }
        internal void AssertSame(GatewayRetirementObservation other)
        {if(other==null || Slot!=other.Slot || MissingError!=other.MissingError || Root!=other.Root || RootAcl!=other.RootAcl || Lock!=other.Lock || LockAcl!=other.LockAcl || (Entry==null)!=(other.Entry==null))throw new OwnerFailure("GW_RETIRE_DRIFT");if(Entry!=null)Entry.AssertSame(other.Entry);string[] a=(string[])names.Clone(),b=(string[])other.names.Clone();Array.Sort(a,StringComparer.Ordinal);Array.Sort(b,StringComparer.Ordinal);if(a.Length!=b.Length)throw new OwnerFailure("GW_RETIRE_DRIFT");for(int i=0;i<a.Length;i++)if(a[i]!=b[i])throw new OwnerFailure("GW_RETIRE_DRIFT");}
        internal void AssertAnchor(GatewayRetirementEntry expected)
        {if(Root!=expected.Root || RootAcl!=expected.RootAcl || Lock!=expected.Lock || LockAcl!=expected.LockAcl)throw new OwnerFailure("GW_RETIRE_DRIFT");}
    }
    internal sealed class GatewayRetirementSnapshot
    {
        internal readonly GatewayCommittedSnapshot Witness;private readonly GatewayRetirementObservation[] slots;
        internal GatewayRetirementSnapshot(GatewayCommittedSnapshot witness,GatewayRetirementObservation[] observations)
        {if(witness==null || observations==null || observations.Length!=5)throw new OwnerFailure("GW_RETIRE_SNAPSHOT");Witness=witness;slots=(GatewayRetirementObservation[])observations.Clone();for(int i=0;i<5;i++)if(slots[i]==null || slots[i].Slot!=i)throw new OwnerFailure("GW_RETIRE_SLOT");}
        internal GatewayRetirementObservation Slot(int index){return slots[index];}
        internal void AssertSame(GatewayRetirementSnapshot other){if(other==null)throw new OwnerFailure("GW_RETIRE_DRIFT");Witness.AssertSame(other.Witness);for(int i=0;i<5;i++)slots[i].AssertSame(other.slots[i]);}
    }
    internal sealed class GatewayRetirementPlan
    {
        private const string Purpose="HyperWatch/EVIDENCE-RETIREMENT-HOLD/1.3.7/schema9";
        internal readonly GatewayCommittedRecord Witness;internal readonly string WitnessSha256;private readonly GatewayRetirementEntry[] entries;
        private GatewayRetirementPlan(GatewayCommittedRecord witness,string witnessHash,GatewayRetirementEntry[] leaves)
        {
            if(witness==null || leaves==null || leaves.Length!=5)throw new OwnerFailure("GW_RETIRE_PLAN");GatewayRetirementFormat.Hex(witnessHash);Witness=witness;WitnessSha256=witnessHash;entries=(GatewayRetirementEntry[])leaves.Clone();
            string[] f=witness.Fields();System.Collections.Generic.HashSet<string> ids=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);foreach(int i in new int[]{14,15,21,25})ids.Add(f[i].Substring(0,26));
            for(int i=0;i<5;i++){GatewayRetirementEntry e=entries[i];if(e==null)throw new OwnerFailure("GW_RETIRE_PLAN");foreach(string id in new string[]{e.Root,e.Lock,e.File})if(id.Substring(0,8)!=f[14].Substring(0,8) || !ids.Add(id.Substring(0,26)))throw new OwnerFailure("GW_RETIRE_IDENTITY");}
            if(entries[4].Root!=f[13] || entries[1].Sha256!=f[18] || entries[2].Sha256!=f[19] || entries[3].Sha256!=f[9] || entries[4].Sha256!=f[11])throw new OwnerFailure("GW_RETIRE_BINDING");
        }
        internal static byte[] Entropy(GatewayRecord current)
        {current.Validate();return GatewayRetirementFormat.Digest(Encoding.UTF8.GetBytes(Purpose+"\n"+current.InstallationId+"\n"+current.SourceCommit+"\n"+current.SourceTree));}
        internal static GatewayCommittedRecord AuthenticateWitness(GatewayCommittedSnapshot snapshot,IImportTransitionCrypto crypto)
        {byte[] clear=null;try{clear=crypto.Unprotect(snapshot.Cipher,GatewayCommittedRecord.Entropy(snapshot.Current));GatewayCommittedRecord record=GatewayCommittedRecord.Decode(clear);record.AssertCurrent(snapshot.Current,snapshot.MainRoot,snapshot.MainFile,snapshot.Root,snapshot.File,snapshot.Build);if(snapshot.Name!=record.Installation+"."+record.Operation+".committed")throw new OwnerFailure("GW_RETIRE_BINDING");return record;}finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}}
        internal static GatewayRetirementPlan Derive(GatewayRetirementSnapshot actual,IImportTransitionCrypto crypto)
        {
            if(actual==null || crypto==null)throw new OwnerFailure("GW_RETIRE_ARGUMENT");GatewayCommittedRecord witness=AuthenticateWitness(actual.Witness,crypto);GatewayRetirementEntry[] entries=new GatewayRetirementEntry[5];
            for(int i=0;i<5;i++){GatewayRetirementObservation o=actual.Slot(i);o.AssertNamespace(witness);if(o.Entry==null)throw new OwnerFailure("GW_RETIRE_MISSING_INITIAL");entries[i]=o.Entry;}
            GatewayRecord original=GatewayImportOriginImage.Decode(actual.Slot(0).Bytes);GatewayImportTransitionPlan transition=new GatewayImportTransitionPlan(original,actual.Slot(1).Bytes,actual.Slot(2).Bytes,actual.Witness.Build);
            string[] f=witness.Fields();if(transition.Digest!=f[7] || transition.StopDigest!=f[8] || transition.OperationId!=f[1] || transition.StopPlan.Generation!=f[20] || !GatewayImportAttemptLog.Equal(GatewayRecordCodec.Encode(transition.Completed),GatewayRecordCodec.Encode(actual.Witness.Current)))throw new OwnerFailure("GW_RETIRE_BINDING");
            GatewayImportTransition.AuthenticateImage(transition,actual.Slot(3).Bytes,crypto);byte[] clear=null;
            try{clear=crypto.Unprotect(actual.Slot(4).Bytes,GatewayPublicationAuthorization.Entropy(transition.Digest));GatewayPublicationAuthorizationRecord wal=GatewayPublicationAuthorizationRecord.Decode(clear);wal.AssertPlan(transition,f[9]);if(wal.Attempt!=f[10] || wal.DirectoryId!=f[13] || wal.MainDirectoryId!=f[14] || wal.StageId!=f[16] || wal.TargetId!=f[17])throw new OwnerFailure("GW_RETIRE_BINDING");}finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
            GatewayRetirementPlan plan=new GatewayRetirementPlan(witness,GatewayImportAttemptPlan.Hash(actual.Witness.Cipher),entries);plan.Encode();return plan;
        }
        internal byte[] Encode()
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s,new UTF8Encoding(false,true))){w.Write(Purpose);GatewayRetirementFormat.Bytes(w,Witness.Encode());GatewayRetirementFormat.Hash(w,WitnessSha256);foreach(GatewayRetirementEntry e in entries)e.Encode(w);w.Flush();if(s.Length>4096)throw new OwnerFailure("GW_RETIRE_BOUNDS");return s.ToArray();}}
        internal static GatewayRetirementPlan Decode(byte[] bytes)
        {if(bytes==null || bytes.Length<1 || bytes.Length>4096)throw new OwnerFailure("GW_RETIRE_BOUNDS");using(MemoryStream s=new MemoryStream(bytes,false))using(BinaryReader r=new BinaryReader(s)){if(GatewayRetirementFormat.Text(r)!=Purpose)throw new OwnerFailure("GW_RETIRE_FORMAT");GatewayCommittedRecord witness=GatewayCommittedRecord.Decode(GatewayRetirementFormat.Bytes(r,4096));string hash=GatewayRetirementFormat.Hash(r);GatewayRetirementEntry[] entries=new GatewayRetirementEntry[5];for(int i=0;i<5;i++)entries[i]=GatewayRetirementEntry.Decode(r,i);GatewayRetirementPlan plan=new GatewayRetirementPlan(witness,hash,entries);if(s.Position!=s.Length || !GatewayImportAttemptLog.Equal(bytes,plan.Encode()))throw new OwnerFailure("GW_RETIRE_FORMAT");return plan;}}
        internal GatewayRetirementEntry Entry(int slot){return entries[slot];}
        internal string Digest{get{return GatewayImportAttemptPlan.Hash(Encode());}}
        internal void AssertWitness(GatewayCommittedSnapshot current,IImportTransitionCrypto crypto)
        {GatewayCommittedRecord actual=AuthenticateWitness(current,crypto);if(WitnessSha256!=GatewayImportAttemptPlan.Hash(current.Cipher) || !GatewayImportAttemptLog.Equal(Witness.Encode(),actual.Encode()))throw new OwnerFailure("GW_RETIRE_BINDING");}
        internal string Classify(GatewayRetirementSnapshot actual,int frames,IImportTransitionCrypto crypto)
        {AssertWitness(actual.Witness,crypto);GatewayRetirementObservation[] leaves=new GatewayRetirementObservation[5];for(int i=0;i<5;i++)leaves[i]=actual.Slot(i);ClassifyLeaves(leaves,frames);return "authenticated-evidence-prefix-hold";}
        internal void AssertRetiredLeaves(GatewayRetirementObservation[] leaves){ClassifyLeaves(leaves,10);}
        private void ClassifyLeaves(GatewayRetirementObservation[] leaves,int frames)
        {
            if(frames<0 || frames>10 || leaves==null || leaves.Length!=5)throw new OwnerFailure("GW_RETIRE_FRAMES");int completed=frames/2;bool uncertain=(frames%2)!=0;
            for(int i=0;i<5;i++){GatewayRetirementObservation o=leaves[i];if(o==null || o.Slot!=i)throw new OwnerFailure("GW_RETIRE_SLOT");o.AssertNamespace(Witness);o.AssertAnchor(entries[i]);if(i<completed){if(o.Entry!=null)throw new OwnerFailure("GW_RETIRE_CONTRADICTION");}else if(o.Entry==null){if(!(uncertain && i==completed))throw new OwnerFailure("GW_RETIRE_UNEXPECTED_ABSENCE");}else entries[i].AssertSame(o.Entry);}
        }
    }

    // Pure byte codecs. Native execution is a separate session-bound adapter.
    internal sealed class GatewayRetirementJournal
    {
        private const int Magic=0x48575231;internal readonly GatewayRetirementPlan Plan;internal readonly int Frames;internal readonly string Previous;
        private GatewayRetirementJournal(GatewayRetirementPlan plan,int frames,string previous){Plan=plan;Frames=frames;Previous=previous;}
        private static byte[] Frame(GatewayRetirementPlan plan,int ordinal,string previous)
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s)){w.Write("HyperWatch/retirement-prefix/1.3.7/schema9");GatewayRetirementFormat.Hash(w,plan.Digest);w.Write(ordinal);w.Write((ordinal-1)/2);w.Write((ordinal%2)==1?"before":"after");GatewayRetirementFormat.Hash(w,previous);w.Flush();return s.ToArray();}}
        private static byte[] FrameEntropy(GatewayRetirementPlan plan){return GatewayRetirementFormat.Digest(Encoding.UTF8.GetBytes("HyperWatch/retirement-frame/1.3.7/schema9\n"+plan.Digest));}
        private static byte[] Open(IImportTransitionCrypto crypto,byte[] cipher,byte[] entropy)
        {byte[] clear=crypto.Unprotect(cipher,entropy);if(clear==null || clear.Length<1 || clear.Length>4096){if(clear!=null)Array.Clear(clear,0,clear.Length);throw new OwnerFailure("GW_RETIRE_BOUNDS");}return clear;}
        private static byte[] Seal(IImportTransitionCrypto crypto,byte[] clear,byte[] entropy)
        {byte[] cipher=crypto.Protect(clear,entropy);if(cipher==null || cipher.Length<1 || cipher.Length>16320)throw new OwnerFailure("GW_RETIRE_BOUNDS");byte[] check=null;try{check=Open(crypto,cipher,entropy);if(!GatewayImportAttemptLog.Equal(check,clear))throw new OwnerFailure("GW_RETIRE_AUTH");return cipher;}finally{if(check!=null)Array.Clear(check,0,check.Length);}}
        internal static byte[] Begin(GatewayRetirementPlan plan,GatewayCommittedSnapshot current,IImportTransitionCrypto crypto)
        {plan.AssertWitness(current,crypto);byte[] clear=plan.Encode(),cipher=Seal(crypto,clear,GatewayRetirementPlan.Entropy(current.Current));using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s)){w.Write(Magic);w.Write(1);GatewayRetirementFormat.Bytes(w,cipher);w.Flush();return s.ToArray();}}
        internal static GatewayRetirementJournal Read(byte[] image,GatewayCommittedSnapshot current,IImportTransitionCrypto crypto)
        {if(current==null)throw new OwnerFailure("GW_RETIRE_ARGUMENT");return ReadCore(image,current.Current,crypto,delegate(GatewayRetirementPlan plan){plan.AssertWitness(current,crypto);});}
        internal static GatewayRetirementJournal ReadAudit(byte[] image,GatewayRecord actual,GatewayCommittedRecord historical,string witnessHash,IImportTransitionCrypto crypto)
        {return ReadCore(image,actual,crypto,delegate(GatewayRetirementPlan plan){if(historical==null || plan.WitnessSha256!=witnessHash || !GatewayImportAttemptLog.Equal(plan.Witness.Encode(),historical.Encode()))throw new OwnerFailure("GW_RUNTIME_AUDIT_BINDING");});}
        // The complete frames of a journal whose last write was cut off. Without
        // a complete beginning there is nothing to go on from, and this fails.
        internal static GatewayRetirementJournal ReadPrefix(byte[] image,GatewayCommittedSnapshot current,IImportTransitionCrypto crypto,out int length)
        {if(current==null)throw new OwnerFailure("GW_RETIRE_ARGUMENT");return ReadCore(image,current.Current,crypto,delegate(GatewayRetirementPlan plan){plan.AssertWitness(current,crypto);},true,out length);}
        private static GatewayRetirementJournal ReadCore(byte[] image,GatewayRecord current,IImportTransitionCrypto crypto,Action<GatewayRetirementPlan> validate)
        {int length;return ReadCore(image,current,crypto,validate,false,out length);}
        private static GatewayRetirementJournal ReadCore(byte[] image,GatewayRecord current,IImportTransitionCrypto crypto,Action<GatewayRetirementPlan> validate,bool prefix,out int length)
        {
            if(image==null || image.Length<13 || image.Length>GatewayRetirementFormat.MaximumJournal)throw new OwnerFailure("GW_RETIRE_BOUNDS");byte[] clear=null;
            try{using(MemoryStream s=new MemoryStream(image,false))using(BinaryReader r=new BinaryReader(s)){if(r.ReadInt32()!=Magic || r.ReadInt32()!=1)throw new OwnerFailure("GW_RETIRE_FORMAT");byte[] cipher=GatewayRetirementFormat.Bytes(r,16320);clear=Open(crypto,cipher,GatewayRetirementPlan.Entropy(current));GatewayRetirementPlan plan=GatewayRetirementPlan.Decode(clear);Array.Clear(clear,0,clear.Length);clear=null;validate(plan);string previous=GatewayImportAttemptPlan.Hash(cipher);int n=0;
                while(s.Position<s.Length){if(++n>10)throw new OwnerFailure("GW_RETIRE_FRAMES");length=(int)s.Position;
                    try{cipher=GatewayRetirementFormat.Bytes(r,16320);clear=Open(crypto,cipher,FrameEntropy(plan));if(!GatewayImportAttemptLog.Equal(clear,Frame(plan,n,previous)))throw new OwnerFailure("GW_RETIRE_SEQUENCE");}
                    catch{if(!prefix)throw;return new GatewayRetirementJournal(plan,n-1,previous);}
                    Array.Clear(clear,0,clear.Length);clear=null;previous=GatewayImportAttemptPlan.Hash(cipher);}length=image.Length;return new GatewayRetirementJournal(plan,n,previous);}}
            finally{if(clear!=null)Array.Clear(clear,0,clear.Length);}
        }
        internal static byte[] Advance(byte[] image,GatewayCommittedSnapshot current,IImportTransitionCrypto crypto)
        {GatewayRetirementJournal prior=Read(image,current,crypto);if(prior.Frames==10)throw new OwnerFailure("GW_RETIRE_COMPLETE_HOLD");byte[] cipher=Seal(crypto,Frame(prior.Plan,prior.Frames+1,prior.Previous),FrameEntropy(prior.Plan));using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s)){w.Write(image);GatewayRetirementFormat.Bytes(w,cipher);w.Flush();if(s.Length>GatewayRetirementFormat.MaximumJournal)throw new OwnerFailure("GW_RETIRE_BOUNDS");return s.ToArray();}}
    }
    internal interface IRetirementRecoveryBackend : IDisposable{GatewayRetirementSnapshot Capture();byte[] ReadJournal();}
    internal sealed partial class GatewayRetirementRecovery : IDisposable
    {
        private readonly object gate=new object();private readonly IRetirementRecoveryBackend backend;private readonly IImportTransitionCrypto crypto;private GatewayRetirementSnapshot snapshot;private byte[] journal;private bool used,blocked,closed,recovered;private GatewayRetirementPlan historicalPlan;private readonly GatewayPublicationReservation stopOwner=new GatewayPublicationReservation();
        internal GatewayRetirementRecovery(IRetirementRecoveryBackend files,IImportTransitionCrypto protector){if(files==null || protector==null)throw new OwnerFailure("GW_RETIRE_ARGUMENT");backend=files;crypto=protector;}
        internal static GatewayRetirementRecovery RecoverNative(NativeGatewayStore store)
        {if(store==null)throw new OwnerFailure("GW_RETIRE_ARGUMENT");return new GatewayRetirementRecovery(new NativeRetirementBackend(store,false),new NativeImportTransitionCrypto());}
        private string Check()
        {if(closed || blocked || snapshot==null)throw new OwnerFailure("GW_RETIRE_CLOSED");GatewayRetirementJournal parsed=GatewayRetirementJournal.Read(journal,snapshot.Witness,crypto);parsed.Plan.Classify(snapshot,parsed.Frames,crypto);GatewayRetirementSnapshot fresh=backend.Capture();snapshot.AssertSame(fresh);parsed.Plan.Classify(fresh,parsed.Frames,crypto);if(!GatewayImportAttemptLog.Equal(journal,backend.ReadJournal()))throw new OwnerFailure("GW_RETIRE_DRIFT");snapshot.AssertSame(backend.Capture());historicalPlan=parsed.Plan;return "authenticated-evidence-prefix-hold";}
        internal void Recover(){lock(gate){stopOwner.AssertAccess();if(used || closed)throw new OwnerFailure("GW_RETIRE_USED");used=true;try{snapshot=backend.Capture();byte[] image=backend.ReadJournal();if(image==null || image.Length<1 || image.Length>GatewayRetirementFormat.MaximumJournal)throw new OwnerFailure("GW_RETIRE_BOUNDS");journal=(byte[])image.Clone();Check();recovered=true;}catch{blocked=true;throw new OwnerFailure("GW_RETIRE_BLOCKED");}}}
        internal string Classification{get{lock(gate){stopOwner.AssertAccess();try{return Check();}catch{blocked=true;throw new OwnerFailure("GW_RETIRE_BLOCKED");}}}}
        private void CloseCore(){if(closed)return;blocked=true;backend.Dispose();closed=true;}
        public void Dispose(){lock(gate){if(closed)return;stopOwner.AssertOrdinaryClose();CloseCore();}}
    }
}
