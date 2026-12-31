// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private sealed class ImportInputFile : IGatewayImportInputFile
    {
        internal string Name,ObjectId="12345678:0000000000000001:0123456789abcdef";
        internal byte[] Bytes,Security;internal MemoryStream Reader;internal bool Closed,Bad;internal int CloseFailures;
        public string Path{get{return Name;}}public string Identity{get{return ObjectId;}}public byte[] Acl{get{return Security;}}
        public long Length{get{return Bytes.Length;}}public Stream Input{get{if(Reader==null)Reader=new MemoryStream(Bytes,false);return Reader;}}
        public void Check(){if(Closed || Bad)throw new OwnerFailure("GW_TEST_IMPORT_FILE");}
        public void Dispose(){if(CloseFailures-->0)throw new OwnerFailure("GW_TEST_IMPORT_CLOSE");if(Reader!=null)Reader.Dispose();Closed=true;}
    }
    private sealed class ImportInputBackend : IGatewayImportInputBackend
    {
        internal readonly List<string> Calls=new List<string>();internal readonly MemoryStream Bytes=new MemoryStream();
        internal GatewayRecord Current;internal GatewayImportInputPlan Plan;internal ImportInputFile File;internal bool Created,Flushed,Closed;
        internal string Fail="";internal int CloseFailures;internal Action CreatedAction;
        private void Step(string name){Calls.Add(name);if(Fail==name)throw new OwnerFailure("GW_TEST_IMPORT_"+name);}
        public void AssertIntent(GatewayImportInputPlan plan){Step("intent");plan.Assert(Current);}
        public void CreateNew(GatewayImportInputPlan plan){Step("create");Plan=plan;Created=true;if(CreatedAction!=null)CreatedAction();Step("created");}
        public Stream Output{get{Step("output");return Bytes;}}
        public void FlushAndCloseWriter(long bytes){Step("flush");Check(Bytes.Length==bytes);Flushed=true;Step("writer-close");}
        public IGatewayImportInputFile OpenRead()
        {
            Step("open");Check(Flushed);File=new ImportInputFile {Name=Plan.Path,Bytes=Bytes.ToArray(),Security=GatewayImportInputAcl.Security(Plan.OwnerSid,false)};
            if(Fail=="tamper")File.Bytes[0]^=1;if(Fail=="path")File.Name=@"C:\untrusted\rootfs.tar";
            if(Fail=="acl")File.Security=new byte[0];if(Fail=="identity")File.ObjectId="bad";
            Step("opened");return File;
        }
        public void Dispose(){Calls.Add("dispose");if(CloseFailures-->0)throw new OwnerFailure("GW_TEST_IMPORT_BACKEND_CLOSE");if(File!=null)File.Dispose();Closed=true;}
    }
    private static BundleSource ImportInputFixture(out GatewayRecord record,out GatewayBuildIdentity build,out ImportInputBackend backend)
    {
        BundleSource source=BundleFixture(out record,out build);record.OwnerSid=Sid;record.Credential=new byte[]{1,2,3};record.Profile=@"C:\Users\"+record.AccountName;
        record.Phase="profile";record.Pending="import";record.OperationId="44444444-4444-4444-8444-444444444444";record.Validate();
        backend=new ImportInputBackend {Current=record.Copy()};return source;
    }
    private static byte[] ImportAclBytes(string value)
    {RawSecurityDescriptor raw=new RawSecurityDescriptor(value);byte[] bytes=new byte[raw.BinaryLength];raw.GetBinaryForm(bytes,0);return bytes;}
    private static void ImportInputCases()
    {
        GatewayRecord record;GatewayBuildIdentity build;ImportInputBackend backend;BundleSource source=ImportInputFixture(out record,out build,out backend);
        GatewayImportInputPlan plan=new GatewayImportInputPlan(record);Check(System.IO.Path.GetFileName(plan.Path)=="rootfs.tar" && System.IO.Path.GetFileName(plan.Directory)==record.InstallationId+"."+record.OperationId);
        foreach(bool directory in new bool[]{false,true})
        {
            byte[] acl=GatewayImportInputAcl.Security(Sid,directory);GatewayImportInputAcl.Assert(acl,Sid,directory);checks++;
            RawSecurityDescriptor raw=new RawSecurityDescriptor(acl,0);string good=raw.GetSddlForm(AccessControlSections.All);
            foreach(string changed in new string[]{good.Replace("O:SY","O:"+Sid),good.Replace("D:P","D:"),good+"(A;;FR;;;WD)",good.Replace(";;;"+Sid+")",";;;S-1-1-0)"),good.Replace("(A;;","(A;IO;")})
                Reject("GW_IMPORT_INPUT_ACL",delegate {GatewayImportInputAcl.Assert(ImportAclBytes(changed),Sid,directory);});
            foreach(int permission in new int[]{0x2,0x4,0x10,0x10000,0x40000,0x80000,0x10000000})
            {
                RawSecurityDescriptor changed=new RawSecurityDescriptor(acl,0);CommonAce owner=(CommonAce)changed.DiscretionaryAcl[2];
                changed.DiscretionaryAcl[2]=new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,owner.AccessMask|permission,owner.SecurityIdentifier,false,null);
                byte[] bytes=new byte[changed.BinaryLength];changed.GetBinaryForm(bytes,0);Reject("GW_IMPORT_INPUT_ACL",delegate {GatewayImportInputAcl.Assert(bytes,Sid,directory);});
            }
            Reject("GW_IMPORT_INPUT_ACL",delegate {GatewayImportInputAcl.Assert(new byte[0],Sid,directory);});
        }
        GatewayBundleLease lease=new GatewayBundleLease(source,build,record);GatewayImportInput input=new GatewayImportInput(lease,record,build,backend);
        input.Prepare();Check(input.State=="ready" && backend.Created && backend.Flushed && !backend.Closed && !source.Closed);
        Check(input.AssertInput(record)==plan.Path && Convert.ToBase64String(backend.Bytes.ToArray())==Convert.ToBase64String(source.Files["rootfs.tar"].Bytes));
        Check(backend.Calls.IndexOf("intent")<backend.Calls.IndexOf("create") && backend.Calls.IndexOf("flush")<backend.Calls.IndexOf("open"));
        Reject("GW_IMPORT_INPUT_USED",input.Prepare);input.Dispose();Check(source.Closed && backend.Closed && backend.File.Closed && backend.Created);
        Reject("GW_IMPORT_INPUT_NOT_READY",delegate {input.AssertInput(record);});Reject("GW_IMPORT_INPUT_STORE",delegate {GatewayImportInput.PrepareNative(null);});
        foreach(string fault in new string[]{"intent","create","created","output","flush","writer-close","open","opened","tamper","path","acl","identity","source-before","source-during","record-drift"})
        {
            source=ImportInputFixture(out record,out build,out backend);backend.Fail=fault;input=new GatewayImportInput(new GatewayBundleLease(source,build,record),record,build,backend);
            if(fault=="source-before")source.Bad=true;
            BundleSource capturedSource=source;ImportInputBackend capturedBackend=backend;
            if(fault=="source-during")backend.CreatedAction=delegate {capturedSource.Files["rootfs.tar"].Bytes[0]^=1;};
            if(fault=="record-drift")backend.CreatedAction=delegate {capturedBackend.Current.Revision++;};
            try{input.Prepare();throw new Exception("EXPECTED_IMPORT_INPUT_FAULT_"+fault);}catch(OwnerFailure){checks++;}
            Check(input.State=="blocked");int calls=backend.Calls.Count;Reject("GW_IMPORT_INPUT_USED",input.Prepare);Check(backend.Calls.Count==calls);
            if(fault=="intent" || fault=="source-before")Check(!backend.Created);
            backend.Fail="";source.Bad=false;input.Dispose();Check(source.Closed && backend.Closed);
        }
        foreach(string drift in new string[]{"identity","path","acl","record","source","file"})
        {
            source=ImportInputFixture(out record,out build,out backend);input=new GatewayImportInput(new GatewayBundleLease(source,build,record),record,build,backend);input.Prepare();
            if(drift=="identity")backend.File.ObjectId="12345678:0000000000000002:0123456789abcdef";
            if(drift=="path")backend.File.Name=@"C:\untrusted\rootfs.tar";if(drift=="acl")backend.File.Security=new byte[0];
            if(drift=="record")backend.Current.Revision++;if(drift=="source")source.Bad=true;if(drift=="file")backend.File.Bad=true;
            try{input.AssertInput(record);throw new Exception("EXPECTED_IMPORT_INPUT_DRIFT_"+drift);}catch(OwnerFailure){checks++;}Check(input.State=="blocked");
            source.Bad=false;input.Dispose();Check(backend.Closed && source.Closed);
        }
        source=ImportInputFixture(out record,out build,out backend);input=new GatewayImportInput(new GatewayBundleLease(source,build,record),record,build,backend);input.Prepare();backend.File.CloseFailures=1;
        Reject("GW_TEST_IMPORT_CLOSE",input.Dispose);Check(input.State=="closing" && !source.Closed);Reject("GW_IMPORT_INPUT_NOT_READY",delegate {input.AssertInput(record);});input.Dispose();Check(source.Closed && backend.Closed);
        source=ImportInputFixture(out record,out build,out backend);input=new GatewayImportInput(new GatewayBundleLease(source,build,record),record,build,backend);input.Dispose();Check(!backend.Created && backend.Closed && source.Closed);
        source=ImportInputFixture(out record,out build,out backend);GatewayRecord changedRecord=record.Copy();changedRecord.Pending="";changedRecord.OperationId="";
        Reject("GW_IMPORT_INPUT_INTENT",delegate {new GatewayImportInputPlan(changedRecord);});
        lease=new GatewayBundleLease(source,build,record);
        Reject("GW_BUNDLE_BUILD_MISMATCH",delegate {new GatewayImportInput(lease,record,new GatewayBuildIdentity(build.Commit,build.Tree,new string('f',64)),backend);});Check(backend.Calls.Count==0);lease.Dispose();
    }
    private const string InitializationGeneration="44444444-4444-4444-8444-444444444444";
    private static GatewayRecord InitializationRecord()
    {
        GatewayRecord record=NewGatewayRecord();record.OwnerSid=Sid;record.Credential=new byte[]{1,2,3};record.Profile=@"C:\Users\"+record.AccountName;
        record.Phase="profile";record.Pending="import";record.OperationId="33333333-3333-4333-8333-333333333333";record.Validate();return record;
    }
    private static byte[] InitializationKey()
    {return new byte[]{1,35,69,103,137,171,205,239,1,35,69,103,137,171,205,239};}
    private static GatewayInitializationExchange InitializationExchange(Func<long> clock)
    {return new GatewayInitializationExchange(InitializationRecord(),InitializationKey(),InitializationGeneration,new string('d',64),clock);}
    // Fixed synthetic golden wire, independently produced by Python's actual
    // initialize() in cross-language tests. Never a package/config/key source.
    private static byte[] InitializationAck()
    {
        string installation="{\"bundleSha256\":\""+new string('c',64)+"\",\"formatVersion\":1,\"installationId\":\"22222222-2222-4222-8222-222222222222\",\"packageVersion\":\"1.3.7\",\"runGid\":10001,\"runUid\":10001,\"schemaVersion\":9,\"sourceCommit\":\""+new string('a',40)+"\",\"sourceTree\":\""+new string('b',40)+"\",\"windowsOwnerSid\":\""+Sid+"\"}";
        return Utf8("{\"formatVersion\":1,\"gatewayVerified\":false,\"guestSessionVerified\":false,\"installation\":"+installation+
            ",\"keyGeneration\":\""+InitializationGeneration+"\",\"keyProof\":\"7acee5d1a94dbc37643181453f28d4e8ab91eff95908c630bb5c8cb0c4c43951\",\"nonce\":\""+new string('d',64)+
            "\",\"operationId\":\"33333333-3333-4333-8333-333333333333\",\"packageVersion\":\"1.3.7\",\"schemaVersion\":9,\"state\":\"initialized-unverified\"}\n");
    }
    private static byte[] InitializationHeldKey(GatewayInitializationExchange exchange)
    {return (byte[])typeof(GatewayInitializationExchange).GetField("key",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic).GetValue(exchange);}
    private static void InitializationKeyCleared(byte[] bytes)
    {foreach(byte value in bytes)Check(value==0);}
    private static void InitializationCases()
    {
        long now=0;byte[] callerKey=InitializationKey();GatewayRecord record=InitializationRecord();
        GatewayInitializationExchange exchange=new GatewayInitializationExchange(record,callerKey,InitializationGeneration,new string('d',64),delegate{return now;});
        byte[] retained=InitializationHeldKey(exchange);Array.Clear(callerKey,0,callerKey.Length);record.SourceTree=new string('e',40);
        byte[] frame=exchange.Start();string text=System.Text.Encoding.ASCII.GetString(frame);Check(exchange.State=="awaiting" && frame.Length<=4096 && Array.IndexOf(frame,(byte)10)<0);
        Check(text.Contains("\"sourceTree\":\""+new string('b',40)+"\"") && text.EndsWith("\"secretKey\":\"0123456789abcdef0123456789abcdef\"}",StringComparison.Ordinal));
        Array.Clear(frame,0,frame.Length);now=9999;GatewayInitializationExchange.Receipt receipt=exchange.Accept(InitializationAck(),0,false);
        Check(exchange.State=="accepted" && exchange.Rejection==GatewayInitializationRejection.None && receipt.Binding.SourceTree==new string('b',40) && receipt.OperationId==InitializationRecord().OperationId && receipt.KeyGeneration==InitializationGeneration && receipt.Nonce==new string('d',64));
        InitializationKeyCleared(retained);Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Accept(InitializationAck(),0,false);});exchange.Dispose();exchange.Dispose();Check(exchange.State=="closed");
        byte[] ack=InitializationAck();
        for(int offset=0;offset<ack.Length;offset++)
        {
            exchange=InitializationExchange(delegate{return 0;});retained=InitializationHeldKey(exchange);frame=exchange.Start();Array.Clear(frame,0,frame.Length);
            byte[] changed=(byte[])ack.Clone();changed[offset]^=1;Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Accept(changed,0,false);});
            Check(exchange.State=="faulted" && exchange.Rejection==GatewayInitializationRejection.ResponseMismatch);InitializationKeyCleared(retained);Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Start();});exchange.Dispose();
        }
        foreach(byte[] invalid in new byte[][]{null,new byte[0],new byte[4098],Utf8(System.Text.Encoding.UTF8.GetString(ack).TrimEnd()),Utf8(System.Text.Encoding.UTF8.GetString(ack)+"\n"),Utf8(" "+System.Text.Encoding.UTF8.GetString(ack)),Utf8(System.Text.Encoding.UTF8.GetString(ack).Replace("false","true")),Utf8(System.Text.Encoding.UTF8.GetString(ack).Replace("\"formatVersion\":1","\"formatVersion\":1,\"formatVersion\":1"))})
        {
            exchange=InitializationExchange(delegate{return 0;});frame=exchange.Start();Array.Clear(frame,0,frame.Length);Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Accept(invalid,0,false);});
            Check(exchange.Rejection==(invalid==null || invalid.Length==0 || invalid.Length>4097?GatewayInitializationRejection.OutputShape:GatewayInitializationRejection.ResponseMismatch));exchange.Dispose();
        }
        foreach(string failure in new string[]{"exit","stderr","deadline","backwards","before-start","double-start","closed","clock-start","clock-accept","late-send","late-parse","reverse-parse"})
        {
            now=0;int calls=0;exchange=InitializationExchange(delegate{calls++;if(failure=="clock-start" || (failure=="clock-accept" && calls==3))throw new Exception("SYNTHETIC-SECRET-DO-NOT-ECHO");if(failure=="late-send" && calls==2)return 10000;if(failure=="late-parse" && calls==4)return 10000;if(failure=="reverse-parse" && calls==4)return -1;return now;});retained=InitializationHeldKey(exchange);
            if(failure=="before-start")Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Accept(ack,0,false);});
            else if(failure=="clock-start" || failure=="late-send")Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Start();});
            else
            {
                frame=exchange.Start();Array.Clear(frame,0,frame.Length);
                if(failure=="double-start")Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Start();});
                else
                {
                    if(failure=="closed")exchange.Dispose();if(failure=="deadline")now=10000;if(failure=="backwards")now=-1;
                    Reject("GW_INITIALIZE_REJECTED",delegate{exchange.Accept(ack,failure=="exit"?1u:0u,failure=="stderr");});
                }
            }
            GatewayInitializationRejection expected=GatewayInitializationRejection.State;
            if(failure=="exit" || failure=="stderr")expected=GatewayInitializationRejection.ChildFailure;
            else if(failure=="deadline" || failure=="late-send" || failure=="late-parse")expected=GatewayInitializationRejection.Deadline;
            else if(failure=="backwards" || failure=="reverse-parse")expected=GatewayInitializationRejection.ClockInvalid;
            else if(failure=="clock-start" || failure=="clock-accept")expected=GatewayInitializationRejection.ClockFailure;
            Check(exchange.Rejection==expected);
            string diagnostic=GatewayNativeEvidence.FormatFailure("initialize-response",new OwnerFailure("GW_INITIALIZE_"+expected.ToString().ToUpperInvariant()),new Guid("55555555-5555-4555-8555-555555555555"),new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64)),1);
            Check(diagnostic.EndsWith("|initialize-response|GW_INITIALIZE_"+expected.ToString().ToUpperInvariant(),StringComparison.Ordinal) && !diagnostic.Contains("SYNTHETIC-SECRET") && !diagnostic.Contains(new string('d',64)));
            InitializationKeyCleared(retained);exchange.Dispose();
        }
        foreach(byte[] invalidKey in new byte[][]{null,new byte[0],new byte[15],new byte[17],new byte[16]})Reject("GW_INITIALIZE_ARGUMENT",delegate{new GatewayInitializationExchange(InitializationRecord(),invalidKey,InitializationGeneration,new string('d',64),delegate{return 0;});});
        foreach(string invalidId in new string[]{null,"",InitializationGeneration.ToUpperInvariant().Replace("44444444","AAAAAAAA"),"44444444-4444-1444-8444-444444444444","44444444-4444-4444-7444-444444444444"})Reject("GW_INITIALIZE_ARGUMENT",delegate{new GatewayInitializationExchange(InitializationRecord(),InitializationKey(),invalidId,new string('d',64),delegate{return 0;});});
        foreach(string invalidNonce in new string[]{null,"",new string('d',63),new string('D',64)})Reject("GW_INITIALIZE_ARGUMENT",delegate{new GatewayInitializationExchange(InitializationRecord(),InitializationKey(),InitializationGeneration,invalidNonce,delegate{return 0;});});
        Reject("GW_INITIALIZE_ARGUMENT",delegate{new GatewayInitializationExchange(null,InitializationKey(),InitializationGeneration,new string('d',64),delegate{return 0;});});
        Reject("GW_INITIALIZE_ARGUMENT",delegate{new GatewayInitializationExchange(InitializationRecord(),InitializationKey(),InitializationGeneration,new string('d',64),null);});
    }
    private static void InitializationWireFixture(bool verify)
    {
        using(GatewayInitializationExchange exchange=InitializationExchange(delegate{return 0;}))
        {
            byte[] frame=exchange.Start();
            try
            {
                if(!verify){using(Stream output=Console.OpenStandardOutput()){output.Write(frame,0,frame.Length);output.WriteByte(10);}return;}
                using(MemoryStream received=new MemoryStream())
                using(Stream input=Console.OpenStandardInput())
                {
                    byte[] bytes=new byte[512];int count;
                    while((count=input.Read(bytes,0,bytes.Length))!=0){received.Write(bytes,0,count);if(received.Length>4097)throw new OwnerFailure("GW_INITIALIZE_REJECTED");}
                    exchange.Accept(received.ToArray(),0,false);Console.WriteLine("PASS_OFFLINE_INITIALIZATION_WIRE_ONLY");
                }
            }
            finally{Array.Clear(frame,0,frame.Length);}
        }
    }
}
