// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using HyperWatch.GatewayOwner;

internal static partial class GatewayOwnerOffline
{
    private static string BundleHash(byte[] bytes)
    {using(SHA256 hash=SHA256.Create())return BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    private sealed class BundleFile : IGatewayBundleFile
    {
        internal byte[] Bytes;internal MemoryStream Stream;internal bool Bad,Closed;internal int CloseFailures;
        public long Length {get{return Bytes.Length;}}
        public Stream Input {get{if(Stream==null)Stream=new MemoryStream(Bytes,false);return Stream;}}
        public void Check() {if(Closed || Bad)throw new OwnerFailure("GW_TEST_BUNDLE_FILE");}
        public void Dispose() {if(CloseFailures-->0)throw new OwnerFailure("GW_TEST_BUNDLE_CLOSE");Closed=true;if(Stream!=null)Stream.Dispose();}
    }
    private sealed class BundleSource : IGatewayBundleSource
    {
        internal readonly Dictionary<string,BundleFile> Files=new Dictionary<string,BundleFile>(StringComparer.Ordinal);
        internal bool Closed,Bad;internal int CloseFailures,Opened;internal string[] OverrideNames;
        public void Check() {if(Closed || Bad)throw new OwnerFailure("GW_TEST_BUNDLE_SOURCE");}
        public string[] Names() {return OverrideNames??new List<string>(Files.Keys).ToArray();}
        public IGatewayBundleFile Open(string name) {Opened++;BundleFile file;if(!Files.TryGetValue(name,out file))throw new OwnerFailure("GW_TEST_BUNDLE_MISSING");return file;}
        public void Dispose() {if(CloseFailures-->0)throw new OwnerFailure("GW_TEST_BUNDLE_CLOSE");Closed=true;}
    }
    private static BundleSource BundleFixture(out GatewayRecord record,out GatewayBuildIdentity build)
    {
        BundleSource source=new BundleSource();string[] roles={"rootfs","supervisor","licenses","inventory"},names={"rootfs.tar","supervisor.py","licenses.txt","inventory.json"};
        foreach(string name in names)source.Files.Add(name,new BundleFile {Bytes=Utf8("SYNTHETIC-OFFLINE-"+name+"\n")});
        string[] components={"distribution","java","tomcat","guacamole","jsonAuth","guacd","python"},versions={"Ubuntu-24.04","17.0.20.1+1","9.0.123","1.6.0","1.6.0","1.6.0","3.12.3"};
        StringBuilder text=new StringBuilder("{\n  \"formatVersion\": 1,\n  \"packageVersion\": \"1.3.7\",\n  \"schemaVersion\": 9,\n  \"sourceCommit\": \""+new string('a',40)+"\",\n  \"sourceTree\": \""+new string('b',40)+"\",\n  \"architecture\": \"linux-x64\",\n  \"components\": {\n");
        for(int i=0;i<components.Length;i++)text.Append("    \"").Append(components[i]).Append("\": {\n      \"version\": \"").Append(versions[i]).Append("\",\n      \"sourceUrl\": \"https://fixtures.example.test/").Append(components[i]).Append("\",\n      \"sourceSha256\": \"").Append(new string('c',64)).Append("\"\n    }").Append(i+1<components.Length?",\n":"\n");
        text.Append("  },\n  \"files\": [\n");
        for(int i=0;i<roles.Length;i++)text.Append("    {\n      \"role\": \"").Append(roles[i]).Append("\",\n      \"path\": \"").Append(names[i]).Append("\",\n      \"bytes\": ").Append(source.Files[names[i]].Bytes.Length).Append(",\n      \"sha256\": \"").Append(BundleHash(source.Files[names[i]].Bytes)).Append("\"\n    }").Append(i+1<roles.Length?",\n":"\n");
        text.Append("  ]\n}\n");source.Files.Add("MANAGED-GATEWAY-BUNDLE.json",new BundleFile {Bytes=Utf8(text.ToString())});
        record=NewGatewayRecord();record.BundleSha256=BundleHash(source.Files["MANAGED-GATEWAY-BUNDLE.json"].Bytes);
        build=new GatewayBuildIdentity(record.SourceCommit,record.SourceTree,BundleHash(source.Files["supervisor.py"].Bytes));return source;
    }
    private static void BundleCases()
    {
        GatewayRecord record;GatewayBuildIdentity build;BundleSource source=BundleFixture(out record,out build);
        Reject("GW_BUNDLE_BUILD_IDENTITY",delegate {GatewayBuildIdentity.Current();});
        foreach(string invalid in new string[] {"",new string('A',40),new string('a',39)})Reject("GW_BUNDLE_BUILD_IDENTITY",delegate {new GatewayBuildIdentity(invalid,new string('b',40),new string('c',64));});
        GatewayBundleLease lease=new GatewayBundleLease(source,build,record);
        Reject("GW_BUNDLE_UNVERIFIED",lease.Check);lease.Verify();lease.Check();Check(source.Opened==5);
        using(MemoryStream copy=new MemoryStream()){lease.CopyRootfs(copy);Check(Convert.ToBase64String(copy.ToArray())==Convert.ToBase64String(source.Files["rootfs.tar"].Bytes));}
        Reject("GW_BUNDLE_ALREADY_USED",lease.Verify);lease.Dispose();Check(source.Closed);foreach(BundleFile file in source.Files.Values)Check(file.Closed);
        Reject("GW_BUNDLE_UNVERIFIED",lease.Check);
        string original=Encoding.UTF8.GetString(source.Files["MANAGED-GATEWAY-BUNDLE.json"].Bytes);
        foreach(Func<string,string> change in new Func<string,string>[] {
            delegate(string s){return s.TrimEnd();},delegate(string s){return s.Replace("\n","\r\n");},delegate(string s){return "\ufeff"+s;},
            delegate(string s){return s.Replace("\"formatVersion\": 1","\"formatVersion\": 01");},delegate(string s){return s.Replace("\"formatVersion\": 1","\"formatVersion\": true");},
            delegate(string s){return s.Replace("\"formatVersion\": 1","\"formatVersion\": 1,\n  \"formatVersion\": 1");},
            delegate(string s){return s.Replace("\"schemaVersion\": 9","\"schemaVersion\": 10");},delegate(string s){return s.Replace("linux-x64","windows-x64");},
            delegate(string s){return s.Replace(new string('a',40),new string('f',40));},delegate(string s){return s.Replace(new string('b',40),new string('f',40));},
            delegate(string s){return s.Replace("17.0.20.1+1","21.0.20.1+1");},delegate(string s){return s.Replace("https://fixtures.example.test/distribution","https://user:secret@fixtures.example.test/distribution");},
            delegate(string s){return s.Replace("https://fixtures.example.test/distribution","https://fixtures.example.test/distribution?token=secret");},
            delegate(string s){return s.Replace("\"rootfs\"","\"supervisor\"");},delegate(string s){return s.Replace("rootfs.tar","CON.tar");},
            delegate(string s){return s.Replace("rootfs.tar","../rootfs.tar");},delegate(string s){return s.Replace("rootfs.tar","rootfs.py");},
            delegate(string s){return s.Replace("\"bytes\": 29","\"bytes\": 8589934593");},delegate(string s){return s.Replace("\"role\": \"rootfs\"","\"Role\": \"rootfs\"");},
            delegate(string s){return s.Replace("\"components\": {","\"components\": {\n    \"unknown\": 1,");},delegate(string s){return s.Replace("1.3.7","1.3.5");}
        })
        {
            string bad=change(original);Check(bad!=original);try {GatewayBundleManifest.Parse(Utf8(bad),build);throw new Exception("EXPECTED_BAD_BUNDLE_MANIFEST");}catch(OwnerFailure){checks++;}
        }
        foreach(byte[] bad in new byte[][] {new byte[0],new byte[65537],new byte[]{0xff,0xfe},Utf8("{\"a\":null}\n"),Utf8("{\"a\":-1}\n")})
        {try{GatewayBundleJson.Parse(bad);throw new Exception("EXPECTED_BAD_BUNDLE_JSON");}catch(OwnerFailure){checks++;}}
        foreach(string mode in new string[] {"manifest-hash","payload-hash","supervisor","missing","extra","case-alias","file-check","source-check","close","source-close","copy-drift"})
        {
            source=BundleFixture(out record,out build);
            if(mode=="manifest-hash")record.BundleSha256=new string('f',64);
            if(mode=="payload-hash")source.Files["rootfs.tar"].Bytes[0]^=1;
            if(mode=="supervisor")build=new GatewayBuildIdentity(record.SourceCommit,record.SourceTree,new string('f',64));
            if(mode=="missing")source.Files.Remove("licenses.txt");
            if(mode=="extra")source.Files.Add("unexpected.txt",new BundleFile {Bytes=new byte[]{1}});
            if(mode=="case-alias")source.OverrideNames=new string[]{"MANAGED-GATEWAY-BUNDLE.json","rootfs.tar","supervisor.py","licenses.txt","LICENSES.TXT"};
            if(mode=="file-check")source.Files["supervisor.py"].Bad=true;
            if(mode=="source-check")source.Bad=true;
            lease=new GatewayBundleLease(source,build,record);
            try
            {
                if(mode=="close" || mode=="source-close" || mode=="copy-drift")
                {
                    lease.Verify();
                    if(mode=="copy-drift")
                    {source.Files["rootfs.tar"].Bytes[0]^=1;using(MemoryStream output=new MemoryStream())Reject("GW_BUNDLE_HASH",delegate {lease.CopyRootfs(output);});Reject("GW_BUNDLE_UNVERIFIED",lease.Check);}
                    else
                    {
                        if(mode=="close")source.Files["licenses.txt"].CloseFailures=1;else source.CloseFailures=1;
                        Reject("GW_TEST_BUNDLE_CLOSE",lease.Dispose);Check(!source.Closed);
                    }
                }
                else {try{lease.Verify();throw new Exception("EXPECTED_BUNDLE_CUSTODY_REJECTION");}catch(OwnerFailure){checks++;}Reject("GW_BUNDLE_ALREADY_USED",lease.Verify);Reject("GW_BUNDLE_UNVERIFIED",lease.Check);}
            }
            finally {lease.Dispose();Check(source.Closed);}
        }
        source=BundleFixture(out record,out build);lease=new GatewayBundleLease(source,build,record);lease.Verify();source.Files["rootfs.tar"].Bad=true;
        Reject("GW_TEST_BUNDLE_FILE",lease.Check);source.Files["rootfs.tar"].Bad=false;Reject("GW_BUNDLE_UNVERIFIED",lease.Check);lease.Dispose();
    }
    private static void BundleManifestFixture()
    {
        GatewayRecord record;GatewayBuildIdentity build;BundleFixture(out record,out build);
        using(MemoryStream raw=new MemoryStream())
        {Stream input=Console.OpenStandardInput();byte[] buffer=new byte[4096];int count;while((count=input.Read(buffer,0,buffer.Length))>0){raw.Write(buffer,0,count);if(raw.Length>65536)throw new OwnerFailure("GW_BUNDLE_JSON_BOUNDS");}GatewayBundleManifest.Parse(raw.ToArray(),build);}
        Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_BUNDLE_MANIFEST_ONLY\"}");
    }
}
