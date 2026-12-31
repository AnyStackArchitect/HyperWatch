// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    // A private write-ahead history, not registration, launch or stop authority.
    // No credential/key bytes are written to it, including encrypted credentials.
    internal sealed class GatewayImportAttemptPlan
    {
        internal readonly string InstallationId,OperationId,MachineSid,OwnerSid,Profile,Commit,Tree,Bundle,RecordSha256;
        internal readonly long Revision;
        internal GatewayImportAttemptPlan(GatewayRecord record)
        {
            if(record==null)throw new OwnerFailure("GW_IMPORT_ATTEMPT_ARGUMENT");record=new GatewayImportInputPlan(record).Record;Uuid(record.OperationId);
            InstallationId=record.InstallationId;OperationId=record.OperationId;MachineSid=record.MachineSid;OwnerSid=record.OwnerSid;
            Profile=record.Profile;Commit=record.SourceCommit;Tree=record.SourceTree;Bundle=record.BundleSha256;Revision=record.Revision;
            RecordSha256=Hash(GatewayRecordCodec.Encode(record));
        }
        internal static void Uuid(string value)
        {
            Guid id;if(!Guid.TryParseExact(value,"D",out id) || id.ToString("D")!=value || value[14]!='4' || "89ab".IndexOf(value[19])<0)
                throw new OwnerFailure("GW_IMPORT_ATTEMPT_ID");
        }
        internal static string Hash(byte[] bytes)
        {using(SHA256 hash=SHA256.Create())return BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
        internal void Assert(GatewayRecord current)
        {if(current==null || Hash(GatewayRecordCodec.Encode(current))!=RecordSha256)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BINDING");}
        internal byte[] Encode()
        {
            using(MemoryStream stream=new MemoryStream())
            using(BinaryWriter writer=new BinaryWriter(stream,new UTF8Encoding(false,true)))
            {
                writer.Write(0x48574931);writer.Write(1);writer.Write("1.3.7");writer.Write(9);writer.Write(Revision);
                foreach(string field in new string[]{InstallationId,OperationId,MachineSid,OwnerSid,Profile,Commit,Tree,Bundle,RecordSha256})writer.Write(field);
                writer.Flush();return stream.ToArray();
            }
        }
    }
    internal sealed class GatewayImportAttemptFrame
    {
        internal string Phase="",StorageIdentity="",Registration="",DiskIdentity="",KeyGeneration="",Nonce="",KeyEnvelopeSha256="";
        internal GatewayImportAttemptFrame Copy(){return (GatewayImportAttemptFrame)MemberwiseClone();}
    }
    internal sealed class GatewayImportAttemptLog
    {
        internal const int MaximumBytes=16384;
        private readonly byte[] anchor;
        private readonly Stream stream;
        private readonly Action flush;
        private readonly MemoryStream expected=new MemoryStream();
        private GatewayImportAttemptFrame previous;
        private bool poisoned;
        internal GatewayImportAttemptLog(byte[] sourceAnchor,Stream file,Action durableFlush)
        {
            if(sourceAnchor==null || sourceAnchor.Length<1 || sourceAnchor.Length>2048 || file==null || !file.CanRead || !file.CanWrite || !file.CanSeek || file.Length!=0 || durableFlush==null)
                throw new OwnerFailure("GW_IMPORT_ATTEMPT_JOURNAL_FRESH");
            anchor=(byte[])sourceAnchor.Clone();stream=file;flush=durableFlush;
        }
        private static void Digest(string value){GatewayBundleManifest.Digest(value);}
        private static void Fields(GatewayImportAttemptFrame old,GatewayImportAttemptFrame next)
        {
            if(next==null)throw new OwnerFailure("GW_IMPORT_ATTEMPT_PHASE");
            string phase=old==null?"":old.Phase;
            string required=phase==""?"intent":phase=="intent"?"reserved":phase=="reserved"?"attempted":phase=="attempted"?"registered":phase=="registered"?"initialize-intent":phase=="initialize-intent"?"initialized":"";
            if(required=="" || next.Phase!=required)throw new OwnerFailure("GW_IMPORT_ATTEMPT_PHASE");
            GatewayImportAttemptFrame permitted=old==null?new GatewayImportAttemptFrame():old.Copy();permitted.Phase=next.Phase;
            if(next.Phase=="reserved"){GatewayObjectIdentity.Assert(next.StorageIdentity);permitted.StorageIdentity=next.StorageIdentity;}
            if(next.Phase=="registered")
            {
                Guid id;if(!Guid.TryParseExact(next.Registration,"B",out id) || id==Guid.Empty || id.ToString("B")!=next.Registration)throw new OwnerFailure("GW_IMPORT_ATTEMPT_REGISTRATION");
                GatewayObjectIdentity.Assert(next.DiskIdentity);permitted.Registration=next.Registration;permitted.DiskIdentity=next.DiskIdentity;
            }
            if(next.Phase=="initialize-intent")
            {
                GatewayImportAttemptPlan.Uuid(next.KeyGeneration);Digest(next.KeyEnvelopeSha256);
                if(!Regex.IsMatch(next.Nonce??"","\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_IMPORT_ATTEMPT_NONCE");
                permitted.KeyGeneration=next.KeyGeneration;permitted.Nonce=next.Nonce;permitted.KeyEnvelopeSha256=next.KeyEnvelopeSha256;
            }
            byte[] a=Payload(new byte[0],permitted),b=Payload(new byte[0],next);
            if(!Equal(a,b))throw new OwnerFailure("GW_IMPORT_ATTEMPT_DRIFT");
        }
        private static byte[] Payload(byte[] source,GatewayImportAttemptFrame frame)
        {
            using(MemoryStream output=new MemoryStream())
            using(BinaryWriter writer=new BinaryWriter(output,new UTF8Encoding(false,true)))
            {
                writer.Write(source.Length);writer.Write(source);
                foreach(string text in new string[]{frame.Phase,frame.StorageIdentity,frame.Registration,frame.DiskIdentity,frame.KeyGeneration,frame.Nonce,frame.KeyEnvelopeSha256})
                {if(text==null || text.Length>128)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BOUNDS");writer.Write(text);}
                writer.Flush();return output.ToArray();
            }
        }
        internal static bool Equal(byte[] a,byte[] b)
        {if(a.Length!=b.Length)return false;int difference=0;for(int i=0;i<a.Length;i++)difference|=a[i]^b[i];return difference==0;}
        internal void Append(GatewayImportAttemptFrame next)
        {
            if(poisoned)throw new OwnerFailure("GW_IMPORT_ATTEMPT_POISONED");
            try
            {
                Fields(previous,next);byte[] payload=Payload(anchor,next),digest;
                using(SHA256 hash=SHA256.Create())digest=hash.ComputeHash(payload);
                using(MemoryStream frame=new MemoryStream())
                using(BinaryWriter writer=new BinaryWriter(frame,new UTF8Encoding(false,true)))
                {
                    writer.Write(payload.Length);writer.Write(payload);writer.Write(digest);writer.Flush();byte[] bytes=frame.ToArray();
                    if(expected.Length+bytes.Length>MaximumBytes)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BOUNDS");
                    expected.Write(bytes,0,bytes.Length);stream.Position=stream.Length;stream.Write(bytes,0,bytes.Length);flush();
                }
                byte[] wanted=expected.ToArray();if(stream.Length!=wanted.Length)throw new OwnerFailure("GW_IMPORT_ATTEMPT_READBACK");
                stream.Position=0;byte[] actual=new byte[wanted.Length];int offset=0;
                while(offset<actual.Length){int count=stream.Read(actual,offset,actual.Length-offset);if(count==0)throw new OwnerFailure("GW_IMPORT_ATTEMPT_READBACK");offset+=count;}
                if(!Equal(actual,wanted))throw new OwnerFailure("GW_IMPORT_ATTEMPT_READBACK");previous=next.Copy();
            }
            catch{poisoned=true;throw;}
        }
        private static string Text(BinaryReader reader)
        {
            int length=0,shift=0;
            for(int i=0;;i++)
            {
                if(i>=5)throw new OwnerFailure("GW_IMPORT_ATTEMPT_ENCODING");byte part=reader.ReadByte();if(i==4 && part>7)throw new OwnerFailure("GW_IMPORT_ATTEMPT_ENCODING");
                length|=(part&127)<<shift;if((part&128)==0)break;shift+=7;
            }
            if(length<0 || length>128 || length>reader.BaseStream.Length-reader.BaseStream.Position)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BOUNDS");
            return new UTF8Encoding(false,true).GetString(reader.ReadBytes(length));
        }
        // Exact expected plan is mandatory. A decodable history alone grants
        // no adoption/replay authority, including after a process restart.
        internal static GatewayImportAttemptFrame Inspect(byte[] bytes,GatewayImportAttemptPlan plan)
        {
            if(plan==null || bytes==null || bytes.Length==0 || bytes.Length>MaximumBytes)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BOUNDS");
            try
            {
                byte[] expectedAnchor=plan.Encode();GatewayImportAttemptFrame last=null;int frames=0;
                using(MemoryStream input=new MemoryStream(bytes,false))
                using(BinaryReader reader=new BinaryReader(input,new UTF8Encoding(false,true)))
                using(MemoryStream canonical=new MemoryStream())
                {
                    GatewayImportAttemptLog replay=new GatewayImportAttemptLog(expectedAnchor,canonical,delegate{});
                    while(input.Position<input.Length)
                    {
                        if(++frames>6)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BOUNDS");int size=reader.ReadInt32();
                        if(size<4 || size>4096 || size>input.Length-input.Position-32)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BOUNDS");
                        byte[] payload=reader.ReadBytes(size),digest=reader.ReadBytes(32),actual;
                        using(SHA256 hash=SHA256.Create())actual=hash.ComputeHash(payload);if(!Equal(actual,digest))throw new OwnerFailure("GW_IMPORT_ATTEMPT_DIGEST");
                        using(MemoryStream body=new MemoryStream(payload,false))
                        using(BinaryReader fields=new BinaryReader(body,new UTF8Encoding(false,true)))
                        {
                            int count=fields.ReadInt32();if(count!=expectedAnchor.Length || !Equal(fields.ReadBytes(count),expectedAnchor))throw new OwnerFailure("GW_IMPORT_ATTEMPT_BINDING");
                            last=new GatewayImportAttemptFrame {Phase=Text(fields),StorageIdentity=Text(fields),Registration=Text(fields),DiskIdentity=Text(fields),KeyGeneration=Text(fields),Nonce=Text(fields),KeyEnvelopeSha256=Text(fields)};
                            if(body.Position!=body.Length)throw new OwnerFailure("GW_IMPORT_ATTEMPT_ENCODING");replay.Append(last);
                        }
                    }
                    if(!Equal(bytes,canonical.ToArray()))throw new OwnerFailure("GW_IMPORT_ATTEMPT_ENCODING");return last.Copy();
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_IMPORT_ATTEMPT_CORRUPT");}
        }
    }
    internal interface IGatewayImportAttemptBackend : IDisposable
    {
        void AssertIntent(GatewayImportAttemptPlan plan);
        Stream CreateNew(GatewayImportAttemptPlan plan);
        void Flush();
        void Verify(byte[] expected);
    }
    internal sealed class GatewayImportAttempt : IDisposable
    {
        private readonly object gate=new object();private readonly GatewayPublicationReservation publication=new GatewayPublicationReservation();
        private readonly GatewayImportAttemptPlan plan;
        private readonly IGatewayImportAttemptBackend backend;
        private GatewayImportAttemptLog log;private GatewayImportHistoryV2Log v2;private readonly bool version2;
        internal bool IsVersion2{get{return version2;}}
        private GatewayImportAttemptFrame frame;
        private Stream stream;
        private bool used,closed,stopObligation;private string state;
        internal bool StopObligation {get{lock(gate)return stopObligation;}}
        internal string State {get{lock(gate)return state;}private set{state=value;}}
        internal GatewayImportAttempt(GatewayRecord intent,IGatewayImportAttemptBackend platform):this(intent,platform,false){}
        internal GatewayImportAttempt(GatewayRecord intent,IGatewayImportAttemptBackend platform,bool useVersion2)
        {if(platform==null)throw new OwnerFailure("GW_IMPORT_ATTEMPT_ARGUMENT");plan=new GatewayImportAttemptPlan(intent);backend=platform;version2=useVersion2;State="new";}
        internal static GatewayImportAttempt PrepareNative(NativeGatewayStore store)
        {if(store==null)throw new OwnerFailure("GW_IMPORT_ATTEMPT_STORE");return new GatewayImportAttempt(store.Read(),new NativeGatewayImportAttemptBackend(store),true);}
        private byte[] Readback()
        {
            if(stream.Length<1 || stream.Length>GatewayImportAttemptLog.MaximumBytes)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BOUNDS");
            byte[] bytes=new byte[(int)stream.Length];stream.Position=0;int offset=0;
            while(offset<bytes.Length){int count=stream.Read(bytes,offset,bytes.Length-offset);if(count==0)throw new OwnerFailure("GW_IMPORT_ATTEMPT_READBACK");offset+=count;}return bytes;
        }
        private void Append(GatewayImportAttemptFrame next)
        {
            if(version2){GatewayImportHistoryV2Frame full=frame==null?new GatewayImportHistoryV2Frame():v2.Latest;full.Common=next.Copy();AppendV2(full);}
            else AppendChecked(next,delegate{log.Append(next);});
        }
        private void AppendV2(GatewayImportHistoryV2Frame next)
        {if(!version2 || v2==null)throw new OwnerFailure("GW_IMPORT_HISTORY_VERSION");GatewayImportHistoryV2Frame owned=next.Copy();AppendChecked(owned.Common,delegate{v2.Append(owned);});}
        private void AppendChecked(GatewayImportAttemptFrame next,Action append)
        {
            try
            {
                if(closed || State=="blocked" || State=="closing")throw new OwnerFailure("GW_IMPORT_ATTEMPT_CLOSED");
                backend.AssertIntent(plan);append();byte[] bytes=Readback();GatewayImportHistory.Inspect(bytes,plan);backend.Verify(bytes);backend.AssertIntent(plan);
                frame=next.Copy();State=next.Phase;
            }
            catch{State="blocked";throw;}
        }
        internal void Begin()
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(used || closed || State!="new")throw new OwnerFailure("GW_IMPORT_ATTEMPT_USED");used=true;stopObligation=true;
                try{backend.AssertIntent(plan);stream=backend.CreateNew(plan);if(version2)v2=new GatewayImportHistoryV2Log(plan,stream,backend.Flush);else log=new GatewayImportAttemptLog(plan.Encode(),stream,backend.Flush);Append(new GatewayImportAttemptFrame {Phase="intent"});}
                catch{State="blocked";throw;}
            }
        }
        private GatewayImportAttemptFrame Next(string phase)
        {if(frame==null || closed || State=="blocked" || State=="closing")throw new OwnerFailure("GW_IMPORT_ATTEMPT_CLOSED");GatewayImportAttemptFrame next=frame.Copy();next.Phase=phase;return next;}
        private void Change(Action action)
        {lock(gate){publication.AssertAccess();if(closed)throw new OwnerFailure("GW_IMPORT_ATTEMPT_CLOSED");try{action();}catch{State="blocked";throw;}}}
        internal void RecordStorage(string identity)
        {Change(delegate{if(version2)throw new OwnerFailure("GW_IMPORT_HISTORY_VERSION");GatewayImportAttemptFrame next=Next("reserved");next.StorageIdentity=identity;Append(next);});}
        internal void BeforeImport()
        {Change(delegate{stopObligation=true;Append(Next("attempted"));});}
        internal void RecordRegistration(string registration,string diskIdentity)
        {Change(delegate{if(version2)throw new OwnerFailure("GW_IMPORT_HISTORY_VERSION");GatewayImportAttemptFrame next=Next("registered");next.Registration=registration;next.DiskIdentity=diskIdentity;Append(next);});}
        // V2 journal operations record protected metadata, never issue native
        // capabilities. The parent must own each actual measurement/effect.
        private GatewayImportHistoryV2Frame NextV2(string phase)
        {if(!version2 || v2==null || frame==null)throw new OwnerFailure("GW_IMPORT_HISTORY_VERSION");GatewayImportHistoryV2Frame next=v2.Latest;next.Common=Next(phase);return next;}
        internal void RecordReservedStorage(string identity,string acl)
        {Change(delegate{GatewayImportHistoryV2Frame next=NextV2("reserved");next.Common.StorageIdentity=identity;next.StorageAcl=acl;AppendV2(next);});}
        internal void RecordRawRegistration(string registration,string disk,string beforeAcl)
        {Change(delegate{GatewayImportHistoryV2Frame next=NextV2("observed-raw");next.Common.Registration=registration;next.Common.DiskIdentity=disk;next.DiskBeforeAcl=beforeAcl;AppendV2(next);});}
        internal void BeforeStorageHardening(string expectedAcl)
        {Change(delegate{GatewayImportHistoryV2Frame next=NextV2("storage-hardening-intent");next.DiskAfterAcl=expectedAcl;AppendV2(next);});}
        internal void RecordStorageHardened(string measuredAcl)
        {Change(delegate{GatewayImportHistoryV2Frame next=NextV2("storage-hardened");if(next.DiskAfterAcl!=measuredAcl)throw new OwnerFailure("GW_IMPORT_HISTORY_ACL");AppendV2(next);});}
        private void AssertConfiguration(GatewayConfigurationRequest request,GatewayImportHistoryV2Frame actual)
        {if(request==null || request.Binding.InstallationId!=plan.InstallationId || request.Binding.OwnerSid!=plan.OwnerSid || request.Binding.SourceCommit!=plan.Commit || request.Binding.SourceTree!=plan.Tree || request.Binding.BundleSha256!=plan.Bundle || request.Operation!=plan.OperationId || request.Profile!=plan.Profile || request.Registration!=actual.Common.Registration)throw new OwnerFailure("GW_IMPORT_HISTORY_CONFIGURATION");}
        internal void BeforeConfiguration(GatewayConfigurationRequest request)
        {Change(delegate{GatewayImportHistoryV2Frame next=NextV2("configure-intent");AssertConfiguration(request,next);next.ConfigurationNonce=request.Nonce;next.ConfigurationRequestSha256=GatewayImportAttemptPlan.Hash(request.Encode());AppendV2(next);});}
        internal void RecordConfiguredReadback(GatewayConfigurationRequest request,WslRegistrationFacts measured,string storageId,string diskId,string diskAcl)
        {Change(delegate{GatewayImportHistoryV2Frame next=NextV2("registered");AssertConfiguration(request,next);GatewayConfigurationPolicy.Assert(request,measured,true);if(request.Nonce!=next.ConfigurationNonce || GatewayImportAttemptPlan.Hash(request.Encode())!=next.ConfigurationRequestSha256 || storageId!=next.Common.StorageIdentity || diskId!=next.Common.DiskIdentity || diskAcl!=next.DiskAfterAcl)throw new OwnerFailure("GW_IMPORT_HISTORY_CONFIGURATION");AppendV2(next);});}
        internal GatewayImportHistoryV2Frame ReadV2Progress(GatewayRecord actual)
        {
            lock(gate){publication.AssertAccess();try{if(!version2 || closed || State=="blocked" || State=="closing")throw new OwnerFailure("GW_IMPORT_HISTORY_VERSION");plan.Assert(actual);backend.AssertIntent(plan);byte[] bytes=Readback();GatewayImportHistoryV2Frame result=GatewayImportHistoryV2Log.Inspect(bytes,plan);backend.Verify(bytes);backend.AssertIntent(plan);return result;}catch{if(!closed)State="blocked";throw;}}
        }
        internal void BeforeInitialization(string generation,string nonce,string protectedKeyDigest)
        {Change(delegate{GatewayImportAttemptFrame next=Next("initialize-intent");next.KeyGeneration=generation;next.Nonce=nonce;next.KeyEnvelopeSha256=protectedKeyDigest;Append(next);});}
        internal void AssertRegisteredRecord(GatewayRecord record)
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(closed)throw new OwnerFailure("GW_IMPORT_ATTEMPT_CLOSED");
                try
                {
                    if(State!="registered")throw new OwnerFailure("GW_IMPORT_ATTEMPT_PHASE");plan.Assert(record);backend.AssertIntent(plan);
                    byte[] bytes=Readback();GatewayImportHistory.Inspect(bytes,plan);backend.Verify(bytes);backend.AssertIntent(plan);
                }
                catch{State="blocked";throw;}
            }
        }
        internal void RecordInitialization(GatewayInitializationExchange.Receipt receipt)
        {
            lock(gate)
            {
                publication.AssertAccess();
                if(closed)throw new OwnerFailure("GW_IMPORT_ATTEMPT_CLOSED");
                try
                {
                    GatewayImportAttemptFrame next=Next("initialized");
                    if(receipt==null || receipt.Binding.InstallationId!=plan.InstallationId || receipt.Binding.OwnerSid!=plan.OwnerSid || receipt.Binding.SourceCommit!=plan.Commit || receipt.Binding.SourceTree!=plan.Tree || receipt.Binding.BundleSha256!=plan.Bundle || receipt.OperationId!=plan.OperationId || receipt.KeyGeneration!=next.KeyGeneration || receipt.Nonce!=next.Nonce)
                        throw new OwnerFailure("GW_IMPORT_ATTEMPT_ACK");Append(next);
                }
                catch{State="blocked";throw;}
            }
        }
        internal byte[] ReadInitializedRecord(GatewayRecord record)
        {
            lock(gate)
            {
                publication.AssertAccess();
                try
                {
                    if(closed || State!="initialized")throw new OwnerFailure("GW_IMPORT_ATTEMPT_PHASE");plan.Assert(record);backend.AssertIntent(plan);
                    byte[] bytes=Readback();if(GatewayImportHistory.Inspect(bytes,plan).Phase!="initialized")throw new OwnerFailure("GW_IMPORT_ATTEMPT_PHASE");backend.Verify((byte[])bytes.Clone());backend.AssertIntent(plan);return bytes;
                }
                catch{if(!closed)State="blocked";throw;}
            }
        }
        // Closing journal handles does not clear Linux lifetime or authorize
        // owner/profile/credential/storage cleanup. No clearing API exists.
        internal void PinPublication(object owner,GatewayRecord record,Action action){publication.Pin(gate,owner,delegate{ReadInitializedRecord(record);},action);}
        private void CloseCore(){if(closed)return;State="closing";backend.Dispose();closed=true;State="closed";}
        internal void DisposePublication(object owner){publication.Close(gate,owner,CloseCore);}
        public void Dispose(){lock(gate){if(closed)return;publication.AssertOrdinaryClose();CloseCore();}}
    }
    internal sealed class NativeGatewayImportAttemptBackend : IGatewayImportAttemptBackend
    {
        private readonly NativeGatewayStore store;
        private GatewayPathCustody parent;
        private SafeFileHandle directory,reservation,handle;
        private FileStream file;
        private string rootIdentity,fileIdentity,path;
        private bool used,closed;
        internal static string Root {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper","gateway-import-history");}}
        internal NativeGatewayImportAttemptBackend(NativeGatewayStore state){store=state;}
        public void AssertIntent(GatewayImportAttemptPlan plan)
        {
            if(closed)throw new OwnerFailure("GW_IMPORT_ATTEMPT_CLOSED");new NativeOwnerPlatform().AssertHelper();GatewayRecord current=store.Read();plan.Assert(current);
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();if(plan.Commit!=build.Commit || plan.Tree!=build.Tree)throw new OwnerFailure("GW_IMPORT_ATTEMPT_BUILD");
            GatewayProvision.AssertOwner(current);new NativeOwnerPlatform().ValidateProfile(current.Profile,current.OwnerSid);if(directory!=null){CheckDirectory();CheckNamespace();}
        }
        private static SafeFileHandle Open(string name,uint access,uint share,uint creation,Action beforeCreate=null)
        {
            return GatewayStageNative.WithSecurity(false,delegate(WorkerNative.SecurityAttributes attributes){
                IntPtr pointer=System.Runtime.InteropServices.Marshal.AllocHGlobal(attributes.Size);
                try{System.Runtime.InteropServices.Marshal.StructureToPtr(attributes,pointer,false);if(beforeCreate!=null)beforeCreate();SafeFileHandle value=GatewayStageNative.CreateFileW(name,access,share,pointer,creation,0x08200000,IntPtr.Zero);if(value.IsInvalid){value.Dispose();throw new OwnerFailure("GW_IMPORT_ATTEMPT_OPEN");}return value;}
                finally{System.Runtime.InteropServices.Marshal.FreeHGlobal(pointer);}
            });
        }
        private static void Acl(string name,bool isDirectory)
        {
            FileSystemSecurity value=isDirectory?(FileSystemSecurity)System.IO.Directory.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(name,AccessControlSections.Owner|AccessControlSections.Access);
            byte[] bytes=value.GetSecurityDescriptorBinaryForm();GatewayPathCustody.AssertPrivate(bytes,isDirectory);
            if((new RawSecurityDescriptor(bytes,0).ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)throw new OwnerFailure("GW_IMPORT_ATTEMPT_ACL");
        }
        private void CheckDirectory()
        {
            if(GatewayStageNative.Identity(directory,true)!=rootIdentity)throw new OwnerFailure("GW_IMPORT_ATTEMPT_DIRECTORY");
            using(SafeFileHandle fresh=GatewayStageNative.CreateFileW(Root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero))
                if(fresh.IsInvalid || GatewayStageNative.Identity(fresh,true)!=rootIdentity)throw new OwnerFailure("GW_IMPORT_ATTEMPT_DIRECTORY");Acl(Root,true);
        }
        private void CheckNamespace()
        {
            int count=0;foreach(string entry in System.IO.Directory.EnumerateFileSystemEntries(Root))
            {
                if(++count>2 || (Path.GetFileName(entry)!=".attempt.lock" && (path==null || entry!=path)))throw new OwnerFailure("GW_IMPORT_ATTEMPT_HISTORY_RECONCILE_REQUIRED");
            }
        }
        public Stream CreateNew(GatewayImportAttemptPlan plan)
        {
            if(used || closed)throw new OwnerFailure("GW_IMPORT_ATTEMPT_USED");used=true;store.AssertForwardCore();AssertIntent(plan);
            // Setup must deliberately provision this protected parent; never
            // create/adopt a directory or replay previous history implicitly.
            parent=new GatewayPathCustody(Root,true,true);directory=GatewayStageNative.CreateFileW(Root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            if(directory.IsInvalid)throw new OwnerFailure("GW_IMPORT_ATTEMPT_DIRECTORY");rootIdentity=GatewayStageNative.Identity(directory,true);CheckDirectory();
            string lockPath=Path.Combine(Root,".attempt.lock");reservation=Open(lockPath,0xc0020080,0,4,store.AssertForwardCore);GatewayStageNative.Identity(reservation,false);Acl(lockPath,false);
            WorkerNative.FileInformation information;if(!GatewayStageNative.GetFileInformationByHandle(reservation,out information) || information.SizeHigh!=0 || information.SizeLow!=0)throw new OwnerFailure("GW_IMPORT_ATTEMPT_LOCK");
            int count=0;foreach(string entry in System.IO.Directory.EnumerateFileSystemEntries(Root))if(++count>1 || Path.GetFileName(entry)!=".attempt.lock")throw new OwnerFailure("GW_IMPORT_ATTEMPT_HISTORY_RECONCILE_REQUIRED");
            path=Path.Combine(Root,plan.InstallationId+"."+plan.OperationId+".attempt");GatewayPath.AssertAbsolute(path);handle=Open(path,0xc0020080,1,1,store.AssertForwardCore);fileIdentity=GatewayStageNative.Identity(handle,false);Acl(path,false);
            file=new FileStream(handle,FileAccess.ReadWrite,1,false);store.AssertForwardCore();return new GatewayInstallationStream(file,store.AssertForwardCore);
        }
        public void Flush(){if(closed || file==null)throw new OwnerFailure("GW_IMPORT_ATTEMPT_CLOSED");store.AssertForwardCore();file.Flush(true);store.AssertForwardCore();}
        public void Verify(byte[] expected)
        {
            if(closed || file==null || GatewayStageNative.Identity(handle,false)!=fileIdentity)throw new OwnerFailure("GW_IMPORT_ATTEMPT_FILE");CheckDirectory();CheckNamespace();Acl(path,false);
            using(SafeFileHandle fresh=Open(path,0x80020080,3,3))
            {
                if(GatewayStageNative.Identity(fresh,false)!=fileIdentity)throw new OwnerFailure("GW_IMPORT_ATTEMPT_FILE");
                using(FileStream read=new FileStream(fresh,FileAccess.Read,4096,false))
                {
                    if(read.Length!=expected.Length || read.Length>GatewayImportAttemptLog.MaximumBytes)throw new OwnerFailure("GW_IMPORT_ATTEMPT_READBACK");
                    byte[] bytes=new byte[expected.Length];int offset=0;while(offset<bytes.Length){int count=read.Read(bytes,offset,bytes.Length-offset);if(count==0)throw new OwnerFailure("GW_IMPORT_ATTEMPT_READBACK");offset+=count;}
                    if(!GatewayImportAttemptLog.Equal(bytes,expected) || GatewayStageNative.Identity(fresh,false)!=fileIdentity)throw new OwnerFailure("GW_IMPORT_ATTEMPT_READBACK");
                }
            }
        }
        public void Dispose()
        {
            if(closed)return;if(file!=null)file.Dispose();if(handle!=null)handle.Dispose();if(directory!=null)directory.Dispose();if(parent!=null)parent.Dispose();if(reservation!=null)reservation.Dispose();closed=true;
        }
    }
}
