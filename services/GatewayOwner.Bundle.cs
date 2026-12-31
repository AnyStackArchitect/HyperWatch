// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace HyperWatch.GatewayOwner
{
    internal sealed class GatewayBuildIdentity
    {
        internal readonly string Commit,Tree,SupervisorSha256;
        internal GatewayBuildIdentity(string commit,string tree,string supervisor)
        {
            if(!Regex.IsMatch(commit??"","\\A[0-9a-f]{40}\\z") || !Regex.IsMatch(tree??"","\\A[0-9a-f]{40}\\z") || !Regex.IsMatch(supervisor??"","\\A[0-9a-f]{64}\\z"))
                throw new OwnerFailure("GW_BUNDLE_BUILD_IDENTITY");
            Commit=commit;Tree=tree;SupervisorSha256=supervisor;
        }
        internal static GatewayBuildIdentity Current()
        {
            Dictionary<string,string> fields=new Dictionary<string,string>(StringComparer.Ordinal);
            foreach(CustomAttributeData item in CustomAttributeData.GetCustomAttributes(typeof(GatewayBuildIdentity).Assembly))
            {
                if(item.AttributeType!=typeof(AssemblyMetadataAttribute))continue;
                if(item.ConstructorArguments.Count!=2)throw new OwnerFailure("GW_BUNDLE_BUILD_IDENTITY");
                string key=item.ConstructorArguments[0].Value as string,value=item.ConstructorArguments[1].Value as string;
                if(key!="HyperWatch.SourceCommit" && key!="HyperWatch.SourceTree" && key!="HyperWatch.SupervisorSha256")continue;
                if(fields.ContainsKey(key))throw new OwnerFailure("GW_BUNDLE_BUILD_IDENTITY");fields.Add(key,value);
            }
            if(fields.Count!=3)throw new OwnerFailure("GW_BUNDLE_BUILD_IDENTITY");
            return new GatewayBuildIdentity(fields["HyperWatch.SourceCommit"],fields["HyperWatch.SourceTree"],fields["HyperWatch.SupervisorSha256"]);
        }
    }

    // Bounded canonical JSON for this manifest's objects, arrays, strings and
    // nonnegative integers. No ignored duplicate keys or serializer coercion.
    internal sealed class GatewayBundleJson
    {
        internal sealed class Map : List<KeyValuePair<string,object>>
        {
            internal object Get(string key) {foreach(KeyValuePair<string,object> item in this)if(item.Key==key)return item.Value;throw new OwnerFailure("GW_BUNDLE_FIELDS");}
            internal void Keys(params string[] keys)
            {if(Count!=keys.Length)throw new OwnerFailure("GW_BUNDLE_FIELDS");foreach(KeyValuePair<string,object> item in this)if(Array.IndexOf(keys,item.Key)<0)throw new OwnerFailure("GW_BUNDLE_FIELDS");}
        }
        private readonly string text;private int position,nodes;
        private GatewayBundleJson(string value) {text=value;}
        private void White() {while(position<text.Length && " \t\r\n".IndexOf(text[position])>=0)position++;}
        private char Take() {if(position>=text.Length)throw new OwnerFailure("GW_BUNDLE_JSON");return text[position++];}
        private string ReadString()
        {
            if(Take()!='"')throw new OwnerFailure("GW_BUNDLE_JSON");StringBuilder value=new StringBuilder();
            for(;;)
            {
                char c=Take();if(c=='"')return value.ToString();if(c<32)throw new OwnerFailure("GW_BUNDLE_JSON");
                if(c=='\\')
                {
                    c=Take();int escape="\"\\/bfnrt".IndexOf(c);
                    if(c=='u')
                    {
                        if(position>text.Length-4)throw new OwnerFailure("GW_BUNDLE_JSON");int number;
                        if(!Int32.TryParse(text.Substring(position,4),NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture,out number))throw new OwnerFailure("GW_BUNDLE_JSON");
                        position+=4;c=(char)number;
                    }
                    else {if(escape<0)throw new OwnerFailure("GW_BUNDLE_JSON");c="\"\\/\b\f\n\r\t"[escape];}
                }
                value.Append(c);if(value.Length>2048)throw new OwnerFailure("GW_BUNDLE_JSON_BOUNDS");
            }
        }
        private object Value(int depth)
        {
            if(depth>8 || ++nodes>256)throw new OwnerFailure("GW_BUNDLE_JSON_BOUNDS");White();char c=Take();
            if(c=='"'){position--;return ReadString();}
            if(c=='{')
            {
                Map result=new Map();HashSet<string> names=new HashSet<string>(StringComparer.Ordinal);White();
                if(position<text.Length && text[position]=='}'){position++;return result;}
                for(;;)
                {
                    White();string key=ReadString();if(key.Length>128 || !names.Add(key) || names.Count>64)throw new OwnerFailure("GW_BUNDLE_JSON_FIELDS");
                    White();if(Take()!=':')throw new OwnerFailure("GW_BUNDLE_JSON");result.Add(new KeyValuePair<string,object>(key,Value(depth+1)));
                    White();c=Take();if(c=='}')return result;if(c!=',')throw new OwnerFailure("GW_BUNDLE_JSON");
                }
            }
            if(c=='[')
            {
                List<object> result=new List<object>();White();if(position<text.Length && text[position]==']'){position++;return result;}
                for(;;){if(result.Count>=16)throw new OwnerFailure("GW_BUNDLE_JSON_BOUNDS");result.Add(Value(depth+1));White();c=Take();if(c==']')return result;if(c!=',')throw new OwnerFailure("GW_BUNDLE_JSON");}
            }
            int start=position-1;
            if(c<'0' || c>'9')throw new OwnerFailure("GW_BUNDLE_JSON");
            while(position<text.Length && text[position]>='0' && text[position]<='9')position++;
            long number;if(position-start>16 || !Int64.TryParse(text.Substring(start,position-start),NumberStyles.None,CultureInfo.InvariantCulture,out number) || number>9007199254740991L)
                throw new OwnerFailure("GW_BUNDLE_JSON_NUMBER");return number;
        }
        private static string Quote(string value)
        {
            StringBuilder output=new StringBuilder("\"");
            for(int i=0;i<value.Length;i++)
            {
                char c=value[i];int index="\"\\\b\f\n\r\t".IndexOf(c);
                if(index>=0)output.Append('\\').Append("\"\\bfnrt"[index]);
                else if(c<32 || (Char.IsSurrogate(c) && !(Char.IsHighSurrogate(c) && i+1<value.Length && Char.IsLowSurrogate(value[i+1]))))
                    output.Append("\\u").Append(((int)c).ToString("x4",CultureInfo.InvariantCulture));
                else {output.Append(c);if(Char.IsHighSurrogate(c))output.Append(value[++i]);}
            }
            return output.Append('"').ToString();
        }
        private static string Render(object value,int depth)
        {
            if(value is string)return Quote((string)value);if(value is long)return ((long)value).ToString(CultureInfo.InvariantCulture);
            Map map=value as Map;List<object> array=value as List<object>;int count=map!=null?map.Count:array.Count;
            string open=map!=null?"{":"[",close=map!=null?"}":"]";if(count==0)return open+close;
            StringBuilder output=new StringBuilder(open+"\n");
            for(int i=0;i<count;i++)
            {
                output.Append(new string(' ',(depth+1)*2));if(map!=null)output.Append(Quote(map[i].Key)).Append(": ");
                output.Append(Render(map!=null?map[i].Value:array[i],depth+1)).Append(i+1<count?",\n":"\n");
            }
            return output.Append(new string(' ',depth*2)).Append(close).ToString();
        }
        internal static Map Parse(byte[] bytes)
        {
            if(bytes==null || bytes.Length<1 || bytes.Length>65536)throw new OwnerFailure("GW_BUNDLE_JSON_BOUNDS");
            try
            {
                string raw=new UTF8Encoding(false,true).GetString(bytes);GatewayBundleJson parser=new GatewayBundleJson(raw);object value=parser.Value(0);parser.White();
                if(parser.position!=raw.Length || !(value is Map) || Render(value,0)+"\n"!=raw)throw new OwnerFailure("GW_BUNDLE_CANONICAL");return (Map)value;
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_BUNDLE_JSON");}
        }
    }

    internal sealed class GatewayBundleEntry {internal string Role,Name,Sha256;internal long Bytes;}
    internal static class GatewayBundleManifest
    {
        internal static string Text(GatewayBundleJson.Map map,string name)
        {string result=map.Get(name) as string;if(result==null)throw new OwnerFailure("GW_BUNDLE_FIELDS");return result;}
        internal static long Number(GatewayBundleJson.Map map,string name)
        {object result=map.Get(name);if(!(result is long))throw new OwnerFailure("GW_BUNDLE_FIELDS");return (long)result;}
        private static GatewayBundleJson.Map Object(object value) {GatewayBundleJson.Map map=value as GatewayBundleJson.Map;if(map==null)throw new OwnerFailure("GW_BUNDLE_FIELDS");return map;}
        internal static void Digest(string value) {if(!Regex.IsMatch(value??"","\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_BUNDLE_DIGEST");}
        internal static void Name(string value)
        {if(!Regex.IsMatch(value??"","\\A[A-Za-z0-9][A-Za-z0-9_-]{0,100}\\.(tar|py|json|txt)\\z") || Regex.IsMatch(value,"\\A(con|prn|aux|nul|com[1-9]|lpt[1-9])\\.",RegexOptions.IgnoreCase))throw new OwnerFailure("GW_BUNDLE_FILENAME");}
        internal static GatewayBundleEntry[] Parse(byte[] raw,GatewayBuildIdentity build)
        {
            GatewayBundleJson.Map root=GatewayBundleJson.Parse(raw);root.Keys("formatVersion","packageVersion","schemaVersion","sourceCommit","sourceTree","architecture","components","files");
            if(Number(root,"formatVersion")!=1 || Text(root,"packageVersion")!="1.3.7" || Number(root,"schemaVersion")!=9 || Text(root,"architecture")!="linux-x64")throw new OwnerFailure("GW_BUNDLE_VERSION");
            if(Text(root,"sourceCommit")!=build.Commit || Text(root,"sourceTree")!=build.Tree)throw new OwnerFailure("GW_BUNDLE_SOURCE");
            GatewayBundleJson.Map components=Object(root.Get("components"));components.Keys("distribution","java","tomcat","guacamole","jsonAuth","guacd","python");
            foreach(KeyValuePair<string,object> item in components)
            {
                GatewayBundleJson.Map component=Object(item.Value);component.Keys("version","sourceUrl","sourceSha256");string version=Text(component,"version"),url=Text(component,"sourceUrl");Digest(Text(component,"sourceSha256"));
                if(!Regex.IsMatch(version,"\\A[A-Za-z0-9][A-Za-z0-9.+:_-]{0,79}\\z"))throw new OwnerFailure("GW_BUNDLE_COMPONENT");
                Uri uri;if(!Uri.TryCreate(url,UriKind.Absolute,out uri) || uri.Scheme!="https" || uri.UserInfo!="" || uri.Query!="" || uri.Fragment!="" || url.IndexOfAny(new char[]{'\r','\n','\t','\\'})>=0)throw new OwnerFailure("GW_BUNDLE_COMPONENT_URL");
                if(((item.Key=="guacamole" || item.Key=="jsonAuth" || item.Key=="guacd") && version!="1.6.0") ||
                    (item.Key=="java" && !Regex.IsMatch(version,"\\A17\\.[0-9]+\\.[0-9]+(?:\\.[0-9]+){0,2}(?:[+_-][A-Za-z0-9_.-]+)?\\z")) ||
                    (item.Key=="tomcat" && !Regex.IsMatch(version,"\\A9\\.0\\.[0-9]+\\z")) || (item.Key=="python" && !Regex.IsMatch(version,"\\A3\\.[0-9]+\\.[0-9]+\\z")))throw new OwnerFailure("GW_BUNDLE_COMPONENT");
            }
            List<object> files=root.Get("files") as List<object>;if(files==null || files.Count!=4)throw new OwnerFailure("GW_BUNDLE_FILES");
            HashSet<string> roles=new HashSet<string>(StringComparer.Ordinal),names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);List<GatewayBundleEntry> result=new List<GatewayBundleEntry>();
            foreach(object item in files)
            {
                GatewayBundleJson.Map entry=Object(item);entry.Keys("role","path","bytes","sha256");
                GatewayBundleEntry file=new GatewayBundleEntry {Role=Text(entry,"role"),Name=Text(entry,"path"),Bytes=Number(entry,"bytes"),Sha256=Text(entry,"sha256")};
                Name(file.Name);Digest(file.Sha256);string extension=file.Role=="rootfs"?".tar":file.Role=="supervisor"?".py":file.Role=="licenses"?".txt":file.Role=="inventory"?".json":"";
                if(extension=="" || !roles.Add(file.Role) || !names.Add(file.Name) || String.Equals(file.Name,"MANAGED-GATEWAY-BUNDLE.json",StringComparison.OrdinalIgnoreCase) || !file.Name.EndsWith(extension,StringComparison.Ordinal) || file.Bytes<1 || file.Bytes>8589934592L)throw new OwnerFailure("GW_BUNDLE_FILES");
                if(file.Role=="supervisor" && file.Sha256!=build.SupervisorSha256)throw new OwnerFailure("GW_BUNDLE_SUPERVISOR");result.Add(file);
            }
            return result.ToArray();
        }
    }

    internal interface IGatewayBundleFile : IDisposable {long Length{get;}Stream Input{get;}void Check();}
    internal interface IGatewayBundleSource : IDisposable {void Check();string[] Names();IGatewayBundleFile Open(string name);}
    internal sealed class GatewayBundleLease : IDisposable
    {
        private readonly IGatewayBundleSource source;private readonly List<IGatewayBundleFile> held=new List<IGatewayBundleFile>();
        private readonly HashSet<string> names=new HashSet<string>(StringComparer.Ordinal);private string rootfsName;private bool closed,verified,used;
        private readonly Dictionary<string,GatewayBundleEntry> entries=new Dictionary<string,GatewayBundleEntry>(StringComparer.Ordinal);
        private readonly Dictionary<string,IGatewayBundleFile> files=new Dictionary<string,IGatewayBundleFile>(StringComparer.Ordinal);
        internal GatewayBundleLease(IGatewayBundleSource value,GatewayBuildIdentity build,GatewayRecord record)
        {
            if(value==null || build==null || record==null)throw new OwnerFailure("GW_BUNDLE_ARGUMENT");source=value;
            record.Validate();if(record.SourceCommit!=build.Commit || record.SourceTree!=build.Tree)throw new OwnerFailure("GW_BUNDLE_SOURCE");
            // The caller captures this lease before Verify; failure retains
            // every acquired source/file until explicit cleanup succeeds.
            manifestDigest=record.BundleSha256;identity=build;
        }
        internal GatewayBundleLease(IGatewayBundleSource value,GatewayBuildIdentity build,string commit,string tree,string digest)
        {
            if(value==null || build==null)throw new OwnerFailure("GW_BUNDLE_ARGUMENT");
            if(commit!=build.Commit || tree!=build.Tree)throw new OwnerFailure("GW_BUNDLE_SOURCE");
            GatewayBundleManifest.Digest(digest);
            source=value;manifestDigest=digest;identity=build;
        }
        private readonly string manifestDigest;private readonly GatewayBuildIdentity identity;
        internal void AssertBinding(GatewayRecord record)
        {record.Validate();if(record.SourceCommit!=identity.Commit || record.SourceTree!=identity.Tree || record.BundleSha256!=manifestDigest)throw new OwnerFailure("GW_BUNDLE_SOURCE");}
        internal void AssertBuild(GatewayBuildIdentity build)
        {if(build==null || build.Commit!=identity.Commit || build.Tree!=identity.Tree || build.SupervisorSha256!=identity.SupervisorSha256)throw new OwnerFailure("GW_BUNDLE_BUILD_MISMATCH");}
        // The root file system is about 900 MB and is read several times. Each
        // read waits for the disk, so small reads take minutes on a busy host.
        internal const int ReadBytes=1048576;
        internal static string Hash(Stream input,long bytes,Stream collect)
        {
            input.Position=0;long count=0;byte[] buffer=new byte[ReadBytes];
            using(SHA256 hash=SHA256.Create())
            {
                for(;;){int read=input.Read(buffer,0,buffer.Length);if(read==0)break;count=checked(count+read);if(count>bytes)throw new OwnerFailure("GW_BUNDLE_LENGTH");hash.TransformBlock(buffer,0,read,buffer,0);if(collect!=null)collect.Write(buffer,0,read);}
                if(count!=bytes)throw new OwnerFailure("GW_BUNDLE_LENGTH");hash.TransformFinalBlock(buffer,0,0);input.Position=0;return BitConverter.ToString(hash.Hash).Replace("-","").ToLowerInvariant();
            }
        }
        private IGatewayBundleFile Open(string name) {IGatewayBundleFile file=source.Open(name);if(file==null)throw new OwnerFailure("GW_BUNDLE_FILE");held.Add(file);file.Check();return file;}
        private void Namespace()
        {string[] actual=source.Names();if(actual==null || actual.Length!=names.Count)throw new OwnerFailure("GW_BUNDLE_NAMESPACE");HashSet<string> seen=new HashSet<string>(StringComparer.Ordinal);foreach(string name in actual)if(!names.Contains(name) || !seen.Add(name))throw new OwnerFailure("GW_BUNDLE_NAMESPACE");}
        internal void Verify()
        {
            if(closed || used)throw new OwnerFailure("GW_BUNDLE_ALREADY_USED");used=true;source.Check();
            IGatewayBundleFile manifest=Open("MANAGED-GATEWAY-BUNDLE.json");if(manifest.Length<1 || manifest.Length>65536)throw new OwnerFailure("GW_BUNDLE_LENGTH");
            GatewayBundleEntry[] payload;
            using(MemoryStream raw=new MemoryStream())
            {if(Hash(manifest.Input,manifest.Length,raw)!=manifestDigest)throw new OwnerFailure("GW_BUNDLE_HASH");manifest.Check();payload=GatewayBundleManifest.Parse(raw.ToArray(),identity);}
            names.Add("MANAGED-GATEWAY-BUNDLE.json");foreach(GatewayBundleEntry entry in payload)names.Add(entry.Name);Namespace();
            entries.Add("MANAGED-GATEWAY-BUNDLE.json",new GatewayBundleEntry {Name="MANAGED-GATEWAY-BUNDLE.json",Role="manifest",Bytes=manifest.Length,Sha256=manifestDigest});files.Add("MANAGED-GATEWAY-BUNDLE.json",manifest);
            foreach(GatewayBundleEntry entry in payload)
            {
                IGatewayBundleFile file=Open(entry.Name);if(file.Length!=entry.Bytes || Hash(file.Input,entry.Bytes,null)!=entry.Sha256)throw new OwnerFailure("GW_BUNDLE_HASH");file.Check();entries.Add(entry.Name,entry);files.Add(entry.Name,file);if(entry.Role=="rootfs")rootfsName=entry.Name;
            }
            source.Check();Namespace();foreach(IGatewayBundleFile file in held)file.Check();verified=true;
        }
        internal void Check()
        {
            if(closed || !verified)throw new OwnerFailure("GW_BUNDLE_UNVERIFIED");
            try {source.Check();Namespace();foreach(IGatewayBundleFile file in held)file.Check();}catch{verified=false;throw;}
        }
        internal void VerifyForStaging()
        {
            // Installed admission already verified and still holds these exact
            // files before creating staging parents. Preserve single-use Verify
            // and check that original custody; never reopen or retry a failed
            // verifier, invalidated source, or disposed lease.
            if(!used)Verify();else Check();
        }
        internal void CopyRootfs(Stream destination)
        {CopyFile(rootfsName,destination);}
        internal GatewayBundleEntry[] Inventory()
        {
            Check();List<GatewayBundleEntry> result=new List<GatewayBundleEntry>();
            foreach(GatewayBundleEntry entry in entries.Values)result.Add(new GatewayBundleEntry {Name=entry.Name,Role=entry.Role,Bytes=entry.Bytes,Sha256=entry.Sha256});return result.ToArray();
        }
        internal void CopyFile(string name,Stream destination)
        {
            if(destination==null || !destination.CanWrite)throw new OwnerFailure("GW_BUNDLE_DESTINATION");Check();
            GatewayBundleEntry entry;if(name==null || !entries.TryGetValue(name,out entry))throw new OwnerFailure("GW_BUNDLE_FILENAME");
            try {if(Hash(files[name].Input,entry.Bytes,destination)!=entry.Sha256)throw new OwnerFailure("GW_BUNDLE_HASH");Check();}catch{verified=false;throw;}
        }
        public void Dispose()
        {if(closed)return;for(int i=held.Count-1;i>=0;i--){held[i].Dispose();held.RemoveAt(i);}source.Dispose();closed=true;verified=false;}
    }

    internal sealed class NativeGatewayBundleFile : IGatewayBundleFile
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool GetFileInformationByHandle(SafeFileHandle file,out WorkerNative.FileInformation info);
        private readonly string path;private readonly bool requireOwnerAcl;private readonly SafeFileHandle handle;private FileStream stream;private WorkerNative.FileInformation original;private bool closed;
        internal NativeGatewayBundleFile(string name,bool requireOwnerAcl=true)
        {
            path=name;this.requireOwnerAcl=requireOwnerAcl;handle=CreateFileW(path,0x80020080,1,IntPtr.Zero,3,0x08200000,IntPtr.Zero);
            try {if(handle.IsInvalid)throw new OwnerFailure("GW_BUNDLE_FILE");OwnerNative.Check(GetFileInformationByHandle(handle,out original),"GW_BUNDLE_FILE");Check();stream=new FileStream(handle,FileAccess.Read,GatewayBundleLease.ReadBytes,false);}
            catch {handle.Dispose();throw;}
        }
        public long Length {get{return ((long)original.SizeHigh<<32)|original.SizeLow;}}
        public Stream Input {get{if(closed || stream==null)throw new OwnerFailure("GW_BUNDLE_FILE");return stream;}}
        public void Check()
        {
            WorkerNative.FileInformation now;if(closed)throw new OwnerFailure("GW_BUNDLE_FILE");
            OwnerNative.Check(GetFileInformationByHandle(handle,out now),"GW_BUNDLE_FILE");
            if((now.Attributes&0x410)!=0 || now.Links!=1 || now.Volume==0 || (now.IndexHigh==0 && now.IndexLow==0) || now.Volume!=original.Volume || now.IndexHigh!=original.IndexHigh || now.IndexLow!=original.IndexLow || now.SizeHigh!=original.SizeHigh || now.SizeLow!=original.SizeLow || now.Created.dwHighDateTime!=original.Created.dwHighDateTime || now.Created.dwLowDateTime!=original.Created.dwLowDateTime || now.Written.dwHighDateTime!=original.Written.dwHighDateTime || now.Written.dwLowDateTime!=original.Written.dwLowDateTime)throw new OwnerFailure("GW_BUNDLE_FILE_DRIFT");
            if(requireOwnerAcl)GatewayPathCustody.AssertPrivate(File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),false);
        }
        public void Dispose() {if(closed)return;if(stream!=null)stream.Dispose();else handle.Dispose();closed=true;}
    }
    internal sealed class NativeGatewayBundleSource : IGatewayBundleSource
    {
        private readonly string directory;private readonly bool requireOwnerAcl;private readonly GatewayPathCustody custody;private bool closed;
        internal NativeGatewayBundleSource(string digest) : this(DirectoryFor(digest,"gateway-bundles"),true) { }
        internal static NativeGatewayBundleSource Inbox(string digest) {return new NativeGatewayBundleSource(DirectoryFor(digest,"gateway-inbox"),true);}
        private static string DirectoryFor(string digest,string leaf)
        {GatewayBundleManifest.Digest(digest);return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"HyperWatch-HostHelper",leaf,digest);}
        // Internal staging backend supplies only its derived, private stage path.
        internal static NativeGatewayBundleSource Staged(string directory) {return new NativeGatewayBundleSource(directory,true);}
        internal static NativeGatewayBundleSource ForPackageInspection(string directory)
        {return new NativeGatewayBundleSource(directory,false);}
        private NativeGatewayBundleSource(string path,bool requireOwnerAcl)
        {
            this.requireOwnerAcl=requireOwnerAcl;directory=path;
            if(requireOwnerAcl)
            {
                new NativeOwnerPlatform().AssertHelper();
                custody=new GatewayPathCustody(directory,true,true);
            }
            else custody=GatewayPathCustody.HoldPackageDirectory(directory);
        }
        public void Check() {if(closed)throw new OwnerFailure("GW_BUNDLE_SOURCE_CLOSED");if(requireOwnerAcl)GatewayPathCustody.AssertPrivate(Directory.GetAccessControl(directory,AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),true);}
        public string[] Names()
        {
            Check();List<string> names=new List<string>();foreach(string item in Directory.EnumerateFileSystemEntries(directory))
            {if(names.Count>=5)throw new OwnerFailure("GW_BUNDLE_NAMESPACE");names.Add(Path.GetFileName(item));}return names.ToArray();
        }
        public IGatewayBundleFile Open(string name) {Check();GatewayBundleManifest.Name(name);return new NativeGatewayBundleFile(Path.Combine(directory,name),requireOwnerAcl);}
        public void Dispose() {if(closed)return;custody.Dispose();closed=true;}
    }

    // Setup obtains byte evidence only. The HostHelper separately opens its
    // owned copy with the original service identity and ACL requirements.
    internal static class GatewayBundleInspectionProgram
    {
        // This entry point reads one bundle. It has no native owner, service,
        // prerequisite, publication or lifecycle commands.
        private static int Main(string[] args)
        {
            if (args == null || args.Length != 4 || !Path.IsPathRooted(args[0]))
                return 2;
            try
            {
                GatewayPackageBundleInspection.Verify(args[0], args[1], args[2], args[3]);
                return 0;
            }
            catch (Exception)
            {
                return 1;
            }
        }
    }

    public static class GatewayPackageBundleInspection
    {
        public static void Verify(string directory,string sourceCommit,string sourceTree,string manifestSha256)
        {
            GatewayBuildIdentity build=GatewayBuildIdentity.Current();
            using(NativeGatewayBundleSource source=NativeGatewayBundleSource.ForPackageInspection(directory))
            using(GatewayBundleLease bundle=new GatewayBundleLease(source,build,sourceCommit,sourceTree,manifestSha256))
                bundle.Verify();
        }
    }
}
