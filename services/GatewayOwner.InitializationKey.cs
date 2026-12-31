// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal sealed class GatewayInitializationKeyPlan
    {
        private readonly GatewayRecord record;
        internal readonly GatewayImportAttemptPlan Import;
        internal readonly string Generation;
        internal GatewayInitializationKeyPlan(GatewayRecord intent,string generation)
        {
            if(intent==null)throw new OwnerFailure("GW_KEY_ARGUMENT");record=new GatewayImportInputPlan(intent).Record;Import=new GatewayImportAttemptPlan(record);GatewayImportAttemptPlan.Uuid(generation);Generation=generation;
        }
        internal GatewayRecord Record {get{return record.Copy();}}
        internal byte[] Header()
        {
            using(MemoryStream file=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(file,new UTF8Encoding(false,true)))
            {writer.Write(0x48574b31);writer.Write(1);writer.Write("1.3.7");writer.Write(9);byte[] anchor=Import.Encode();writer.Write(anchor.Length);writer.Write(anchor);writer.Write(Generation);writer.Flush();return file.ToArray();}
        }
        internal byte[] Entropy()
        {
            using(MemoryStream file=new MemoryStream())
            {byte[] purpose=Encoding.ASCII.GetBytes("HyperWatch/JSON-auth-key/1.3.7/schema9\0");file.Write(purpose,0,purpose.Length);byte[] header=Header();file.Write(header,0,header.Length);using(SHA256 hash=SHA256.Create())return hash.ComputeHash(file.ToArray());}
        }
    }
    internal static class GatewayInitializationKeyEnvelope
    {
        internal const int MaximumBytes=8192,MaximumCipherBytes=4096;
        internal static byte[] Encode(GatewayInitializationKeyPlan plan,byte[] cipher)
        {
            if(plan==null || cipher==null || cipher.Length<1 || cipher.Length>MaximumCipherBytes)throw new OwnerFailure("GW_KEY_ENVELOPE_BOUNDS");
            using(MemoryStream file=new MemoryStream())using(BinaryWriter writer=new BinaryWriter(file,new UTF8Encoding(false,true)))
            {
                byte[] header=plan.Header();writer.Write(header.Length);writer.Write(header);writer.Write(cipher.Length);writer.Write(cipher);writer.Flush();
                byte[] payload=file.ToArray(),digest;using(SHA256 hash=SHA256.Create())digest=hash.ComputeHash(payload);writer.Write(digest);writer.Flush();
                byte[] result=file.ToArray();if(result.Length>MaximumBytes)throw new OwnerFailure("GW_KEY_ENVELOPE_BOUNDS");return result;
            }
        }
        internal static byte[] Decode(GatewayInitializationKeyPlan plan,byte[] bytes)
        {
            if(plan==null || bytes==null || bytes.Length<40 || bytes.Length>MaximumBytes)throw new OwnerFailure("GW_KEY_ENVELOPE_BOUNDS");
            try
            {
                using(MemoryStream file=new MemoryStream(bytes,false))using(BinaryReader reader=new BinaryReader(file,new UTF8Encoding(false,true)))
                {
                    byte[] header=plan.Header();int length=reader.ReadInt32();if(length!=header.Length || !GatewayImportAttemptLog.Equal(header,reader.ReadBytes(length)))throw new OwnerFailure("GW_KEY_ENVELOPE_BINDING");
                    int count=reader.ReadInt32();if(count<1 || count>MaximumCipherBytes || count!=file.Length-file.Position-32)throw new OwnerFailure("GW_KEY_ENVELOPE_BOUNDS");
                    byte[] cipher=reader.ReadBytes(count),digest=reader.ReadBytes(32),canonical=Encode(plan,cipher);
                    if(digest.Length!=32 || !GatewayImportAttemptLog.Equal(canonical,bytes))throw new OwnerFailure("GW_KEY_ENVELOPE_INTEGRITY");return cipher;
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_KEY_ENVELOPE_CORRUPT");}
        }
    }
    // Fill writes into caller-owned storage. Unprotect transfers ownership only
    // on success; implementations clear unpublished plaintext on exceptions.
    internal interface IInitializationKeyCrypto
    {
        void Fill(byte[] key);
        byte[] Protect(byte[] key,byte[] entropy);
        byte[] Unprotect(byte[] cipher,byte[] entropy);
    }
    internal interface IInitializationKeyBackend : IDisposable
    {
        void AssertIntent(GatewayInitializationKeyPlan plan);
        Stream CreateNew(GatewayInitializationKeyPlan plan);
        void Flush();
        void Verify(byte[] expected);
    }
    // Preparation only. This lease has no registration/launch/stop authority.
    // Plaintext exists only in caller-owned byte arrays within bounded scopes.
    internal sealed class GatewayInitializationKey : IDisposable
    {
        private readonly object gate=new object();private readonly GatewayPublicationReservation publication=new GatewayPublicationReservation();private readonly GatewayInitializationKeyPlan plan;
        private readonly IInitializationKeyBackend backend;private readonly IInitializationKeyCrypto crypto;
        private byte[] envelope;private bool used,exchangeUsed,closed;private string state="new";
        internal string State {get{lock(gate)return state;}}
        internal string EnvelopeSha256 {get{lock(gate){Check();return GatewayImportAttemptPlan.Hash(envelope);}}}
        internal GatewayInitializationKey(GatewayRecord intent,string generation,IInitializationKeyBackend platform,IInitializationKeyCrypto protector)
        {if(platform==null || protector==null)throw new OwnerFailure("GW_KEY_ARGUMENT");plan=new GatewayInitializationKeyPlan(intent,generation);backend=platform;crypto=protector;}
        internal static GatewayInitializationKey PrepareNative(NativeGatewayStore store,string generation)
        {if(store==null)throw new OwnerFailure("GW_KEY_STORE");return new GatewayInitializationKey(store.Read(),generation,new NativeInitializationKeyBackend(store),new NativeInitializationKeyCrypto(store.RequireForwardCore()));}
        private static void Key(byte[] key)
        {if(key==null || key.Length!=16)throw new OwnerFailure("GW_KEY_VALUE");int nonzero=0;foreach(byte value in key)nonzero|=value;if(nonzero==0)throw new OwnerFailure("GW_KEY_VALUE");}
        private static void Clear(byte[] value){if(value!=null)Array.Clear(value,0,value.Length);}
        private void Check()
        {
            publication.AssertAccess();
            try
            {
                if(closed || (state!="ready" && state!="exchanged") || envelope==null)throw new OwnerFailure("GW_KEY_NOT_READY");
                backend.AssertIntent(plan);GatewayInitializationKeyEnvelope.Decode(plan,envelope);backend.Verify((byte[])envelope.Clone());backend.AssertIntent(plan);
            }
            catch{if(!closed)state="blocked";throw new OwnerFailure("GW_KEY_REJECTED");}
        }
        internal void Prepare()
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(used || closed || state!="new")throw new OwnerFailure("GW_KEY_USED");used=true;byte[] key=new byte[16],check=null,cipher=null;
                try
                {
                    backend.AssertIntent(plan);Stream output=backend.CreateNew(plan);crypto.Fill(key);Key(key);backend.AssertIntent(plan);
                    cipher=crypto.Protect(key,plan.Entropy());envelope=GatewayInitializationKeyEnvelope.Encode(plan,cipher);
                    output.Write(envelope,0,envelope.Length);backend.Flush();backend.Verify((byte[])envelope.Clone());backend.AssertIntent(plan);
                    check=crypto.Unprotect(GatewayInitializationKeyEnvelope.Decode(plan,envelope),plan.Entropy());Key(check);
                    if(!GatewayImportAttemptLog.Equal(key,check))throw new OwnerFailure("GW_KEY_ROUNDTRIP");backend.AssertIntent(plan);backend.Verify((byte[])envelope.Clone());state="ready";
                }
                catch{state="blocked";throw new OwnerFailure("GW_KEY_PREPARATION_BLOCKED");}
                finally{Clear(key);Clear(check);Clear(cipher);}
            }
        }
        internal GatewayInitializationExchange CreateExchange(GatewayImportAttempt history,string nonce,GatewayExchangeDeadline originalParent=null)
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(exchangeUsed || closed)throw new OwnerFailure("GW_KEY_EXCHANGE_USED");exchangeUsed=true;byte[] key=null;GatewayInitializationExchange exchange=null;
                try
                {
                    Check();if(history==null)throw new OwnerFailure("GW_KEY_HISTORY");history.AssertRegisteredRecord(plan.Record);
                    key=crypto.Unprotect(GatewayInitializationKeyEnvelope.Decode(plan,envelope),plan.Entropy());Key(key);Check();
                    // The verified exchange validates nonce before any journal
                    // mutation. It takes a private copy; this copy is cleared.
                    System.Diagnostics.Stopwatch timer=System.Diagnostics.Stopwatch.StartNew();
                    exchange=new GatewayInitializationExchange(plan.Record,key,plan.Generation,nonce,delegate{return timer.ElapsedMilliseconds;},originalParent);
                    if(originalParent!=null)originalParent.Remaining();
                    history.BeforeInitialization(plan.Generation,nonce,GatewayImportAttemptPlan.Hash(envelope));Check();state="exchanged";return exchange;
                }
                catch{if(exchange!=null)exchange.Dispose();state="blocked";throw new OwnerFailure("GW_KEY_EXCHANGE_BLOCKED");}
                finally{Clear(key);}
            }
        }
        internal string AssertPendingRecord(GatewayRecord record)
        {
            lock(gate){publication.AssertAccess();try{plan.Import.Assert(record);Check();return plan.Generation;}catch{if(!closed)state="blocked";throw new OwnerFailure("GW_KEY_REJECTED");}}
        }
        // Existing encrypted bytes only; no plaintext or signing capability.
        internal byte[] ReadEncryptedTransitionEnvelope(GatewayRecord record)
        {lock(gate){AssertPendingRecord(record);return (byte[])envelope.Clone();}}
        internal void PinPublication(object owner,GatewayRecord record,Action action){publication.Pin(gate,owner,delegate{AssertPendingRecord(record);},action);}
        private void CloseCore(){if(closed)return;state="closing";backend.Dispose();closed=true;state="closed";}
        internal void DisposePublication(object owner){publication.Close(gate,owner,CloseCore);}
        public void Dispose(){lock(gate){if(closed)return;publication.AssertOrdinaryClose();CloseCore();}}
    }
    internal sealed class NativeInitializationKeyCrypto : IInitializationKeyCrypto
    {
        private readonly GatewayCoreLifetimeChannel.NativeClaim core;private readonly GatewayTokenDeadline tokenAge;
        // Cold authenticated evidence readers retain the legacy observational
        // decryptor. Managed preparation/runtime producers use the typed one.
        internal NativeInitializationKeyCrypto(){}
        internal NativeInitializationKeyCrypto(GatewayCoreLifetimeChannel.NativeClaim actual,GatewayTokenDeadline age=null){tokenAge=age;if(actual==null)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");actual.Check();core=actual;}
        private void Fence(bool producing){if(core!=null)core.Check();else if(producing)throw new OwnerFailure("GW_CORE_LIFETIME_NATIVE_CLAIM");if(tokenAge!=null)tokenAge.Check();}

        [StructLayout(LayoutKind.Sequential)] private struct Blob {internal uint Length;internal IntPtr Data;}
        [DllImport("bcrypt.dll")]private static extern int BCryptGenRandom(IntPtr algorithm,IntPtr bytes,uint count,uint flags);
        [DllImport("crypt32.dll",CharSet=CharSet.Unicode,SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptProtectData(ref Blob input,string description,ref Blob entropy,IntPtr reserved,IntPtr prompt,uint flags,out Blob output);
        [DllImport("crypt32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptUnprotectData(ref Blob input,IntPtr description,ref Blob entropy,IntPtr reserved,IntPtr prompt,uint flags,out Blob output);
        [DllImport("kernel32.dll")]private static extern IntPtr LocalFree(IntPtr memory);
        private static void Clear(ref Blob value,bool local)
        {if(value.Data!=IntPtr.Zero){for(uint i=0;i<value.Length;i++)Marshal.WriteByte(value.Data,(int)i,0);if(local)LocalFree(value.Data);else Marshal.FreeHGlobal(value.Data);value.Data=IntPtr.Zero;value.Length=0;}}
        private static Blob Copy(byte[] bytes)
        {Blob result=new Blob {Data=Marshal.AllocHGlobal(bytes.Length),Length=(uint)bytes.Length};try{Marshal.Copy(bytes,0,result.Data,bytes.Length);return result;}catch{Clear(ref result,false);throw;}}
        public void Fill(byte[] key)
        {
            Fence(true);new NativeOwnerPlatform().AssertHelper();if(key==null || key.Length!=16)throw new OwnerFailure("GW_KEY_CRYPTO");Blob value=new Blob {Data=Marshal.AllocHGlobal(16),Length=16};
            try{Fence(true);if(BCryptGenRandom(IntPtr.Zero,value.Data,16,2)!=0)throw new OwnerFailure("GW_KEY_CRYPTO");Marshal.Copy(value.Data,key,0,16);Fence(true);}catch{Array.Clear(key,0,key.Length);throw;}finally{Clear(ref value,false);}
        }
        private byte[] Transform(bool protect,byte[] bytes,byte[] additional)
        {
            Fence(protect);new NativeOwnerPlatform().AssertHelper();
            if(bytes==null || (protect?bytes.Length!=16:bytes.Length<1 || bytes.Length>GatewayInitializationKeyEnvelope.MaximumCipherBytes) || additional==null || additional.Length!=32)throw new OwnerFailure("GW_KEY_CRYPTO");
            Blob input=new Blob(),entropy=new Blob(),output=new Blob();byte[] result=null;
            try
            {
                input=Copy(bytes);entropy=Copy(additional);
                Fence(protect);bool okay=protect?CryptProtectData(ref input,null,ref entropy,IntPtr.Zero,IntPtr.Zero,5,out output):CryptUnprotectData(ref input,IntPtr.Zero,ref entropy,IntPtr.Zero,IntPtr.Zero,1,out output);
                if(!okay || output.Data==IntPtr.Zero || output.Length<1 || output.Length>GatewayInitializationKeyEnvelope.MaximumCipherBytes || (!protect && output.Length!=16))throw new OwnerFailure("GW_KEY_CRYPTO");
                result=new byte[output.Length];Marshal.Copy(output.Data,result,0,result.Length);Fence(protect);return result;
            }
            catch{if(result!=null)Array.Clear(result,0,result.Length);throw new OwnerFailure("GW_KEY_CRYPTO");}finally{Clear(ref input,false);Clear(ref entropy,false);Clear(ref output,true);}
        }
        public byte[] Protect(byte[] key,byte[] entropy){return Transform(true,key,entropy);}
        public byte[] Unprotect(byte[] cipher,byte[] entropy){return Transform(false,cipher,entropy);}
    }
    internal sealed class NativeInitializationKeyBackend : IInitializationKeyBackend
    {
        private readonly NativeGatewayStore store;private GatewayPathCustody parent;private SafeFileHandle directory,reservation,handle;private FileStream file;
        private string directoryId,fileId,path;private bool used,closed;
        internal static string Root {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-key-envelope");}}
        internal NativeInitializationKeyBackend(NativeGatewayStore state){store=state;}
        public void AssertIntent(GatewayInitializationKeyPlan plan)
        {
            if(closed)throw new OwnerFailure("GW_KEY_CLOSED");new NativeOwnerPlatform().AssertHelper();GatewayRecord current=store.Read();plan.Import.Assert(current);
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(plan.Import.Commit!=build.Commit || plan.Import.Tree!=build.Tree)throw new OwnerFailure("GW_KEY_BUILD");
            GatewayProvision.AssertOwner(current);new NativeOwnerPlatform().ValidateProfile(current.Profile,current.OwnerSid);if(directory!=null){CheckDirectory();Namespace();}
        }
        private static SafeFileHandle Open(string name,uint access,uint share,uint creation,Action beforeCreate=null)
        {
            return GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes attributes){
                IntPtr pointer=Marshal.AllocHGlobal(attributes.Size);
                try{Marshal.StructureToPtr(attributes,pointer,false);if(beforeCreate!=null)beforeCreate();SafeFileHandle value=GatewayStageNative.CreateFileW(name,access,share,pointer,creation,0x08200000,IntPtr.Zero);if(value.IsInvalid){value.Dispose();throw new OwnerFailure("GW_KEY_FILE");}return value;}
                finally{Marshal.FreeHGlobal(pointer);}
            });
        }
        private static void Acl(string name,bool isDirectory)
        {
            FileSystemSecurity value=isDirectory?(FileSystemSecurity)System.IO.Directory.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access);
            byte[] raw=value.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(raw,isDirectory);if((new RawSecurityDescriptor(raw,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_KEY_ACL");
        }
        private void CheckDirectory()
        {
            if(GatewayStageNative.Identity(directory,true)!=directoryId)throw new OwnerFailure("GW_KEY_DIRECTORY");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(Root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=directoryId)throw new OwnerFailure("GW_KEY_DIRECTORY");Acl(Root,true);
        }
        private void Namespace()
        {int count=0;foreach(string entry in System.IO.Directory.EnumerateFileSystemEntries(Root))if(++count>2 || (Path.GetFileName(entry)!=".key.lock" && (path==null || path!=entry)))throw new OwnerFailure("GW_KEY_HISTORY_RECONCILE_REQUIRED");}
        public Stream CreateNew(GatewayInitializationKeyPlan plan)
        {
            if(used || closed)throw new OwnerFailure("GW_KEY_USED");used=true;store.AssertForwardCore();AssertIntent(plan);parent=new GatewayPathCustody(Root,true,true);
            directory=GatewayStageNative.CreateFileW(Root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(directory.IsInvalid)throw new OwnerFailure("GW_KEY_DIRECTORY");directoryId=GatewayStageNative.Identity(directory,true);CheckDirectory();
            string lockPath=Path.Combine(Root,".key.lock");reservation=Open(lockPath,0xc0020080,0,4,store.AssertForwardCore);GatewayStageNative.Identity(reservation,false);Acl(lockPath,false);
            WorkerNative.FileInformation facts;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out facts) || facts.SizeHigh!=0 || facts.SizeLow!=0)throw new OwnerFailure("GW_KEY_LOCK");
            int count=0;foreach(string entry in System.IO.Directory.EnumerateFileSystemEntries(Root))if(++count>1 || Path.GetFileName(entry)!=".key.lock")throw new OwnerFailure("GW_KEY_HISTORY_RECONCILE_REQUIRED");
            path=Path.Combine(Root,plan.Import.InstallationId+"."+plan.Generation+".key");GatewayPath.AssertAbsolute(path);handle=Open(path,0xc0020080,1,1,store.AssertForwardCore);fileId=GatewayStageNative.Identity(handle,false);Acl(path,false);file=new FileStream(handle,FileAccess.ReadWrite,1,false);store.AssertForwardCore();return new GatewayInstallationStream(file,store.AssertForwardCore);
        }
        public void Flush(){if(closed || file==null)throw new OwnerFailure("GW_KEY_CLOSED");store.AssertForwardCore();file.Flush(true);store.AssertForwardCore();}
        public void Verify(byte[] expected)
        {
            if(closed || file==null || GatewayStageNative.Identity(handle,false)!=fileId)throw new OwnerFailure("GW_KEY_FILE");CheckDirectory();Namespace();Acl(path,false);
            using(SafeFileHandle fresh=Open(path,0x80020080,3,3))
            {
                if(GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_KEY_FILE");
                using(FileStream read=new FileStream(fresh,FileAccess.Read,4096,false))
                {
                    if(read.Length!=expected.Length || read.Length>GatewayInitializationKeyEnvelope.MaximumBytes)throw new OwnerFailure("GW_KEY_READBACK");
                    byte[] actual=new byte[expected.Length];int offset=0;while(offset<actual.Length){int count=read.Read(actual,offset,actual.Length-offset);if(count==0)throw new OwnerFailure("GW_KEY_READBACK");offset+=count;}
                    if(!GatewayImportAttemptLog.Equal(actual,expected) || GatewayStageNative.Identity(fresh,false)!=fileId)throw new OwnerFailure("GW_KEY_READBACK");
                }
            }
        }
        public void Dispose(){if(closed)return;if(file!=null)file.Dispose();if(handle!=null)handle.Dispose();if(directory!=null)directory.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;}
    }
}
