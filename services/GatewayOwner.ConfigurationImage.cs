// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
namespace HyperWatch.GatewayOwner
{
    internal sealed class GatewayPackageJson
    {
        internal sealed class Map : List<KeyValuePair<string,object>>
        {
            internal object Get(string key) {foreach(KeyValuePair<string,object> item in this)if(item.Key==key)return item.Value;throw new OwnerFailure("GW_CONFIG_IMAGE_FIELDS");}
            internal void Keys(params string[] keys)
            {if(Count!=keys.Length)throw new OwnerFailure("GW_CONFIG_IMAGE_FIELDS");foreach(KeyValuePair<string,object> item in this)if(Array.IndexOf(keys,item.Key)<0)throw new OwnerFailure("GW_CONFIG_IMAGE_FIELDS");}
        }
        private readonly string text;private int position,nodes;
        private GatewayPackageJson(string value) {text=value;}
        private void White() {while(position<text.Length && " \t\r\n".IndexOf(text[position])>=0)position++;}
        private char Take() {if(position>=text.Length)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");return text[position++];}
        private string ReadString()
        {
            if(Take()!='"')throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");StringBuilder value=new StringBuilder();
            for(;;)
            {
                char c=Take();if(c=='"'){string result=value.ToString();new UTF8Encoding(false,true).GetBytes(result);return result;}if(c<32)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");
                if(c=='\\')
                {
                    c=Take();int escape="\"\\/bfnrt".IndexOf(c);
                    if(c=='u')
                    {
                        if(position>text.Length-4)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");int number;
                        if(!Int32.TryParse(text.Substring(position,4),NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture,out number))throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");
                        position+=4;c=(char)number;
                    }
                    else {if(escape<0)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");c="\"\\/\b\f\n\r\t"[escape];}
                }
                value.Append(c);if(value.Length>2048)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON_BOUNDS");
            }
        }
        private object Value(int depth)
        {
            if(depth>8 || ++nodes>8192)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON_BOUNDS");White();char c=Take();
            if(c=='"'){position--;return ReadString();}
            if(c=='{')
            {
                Map result=new Map();HashSet<string> names=new HashSet<string>(StringComparer.Ordinal);White();
                if(position<text.Length && text[position]=='}'){position++;return result;}
                for(;;)
                {
                    White();string key=ReadString();if(key.Length>128 || !names.Add(key) || names.Count>64)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON_FIELDS");
                    White();if(Take()!=':')throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");result.Add(new KeyValuePair<string,object>(key,Value(depth+1)));
                    White();c=Take();if(c=='}')return result;if(c!=',')throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");
                }
            }
            if(c=='[')
            {
                List<object> result=new List<object>();White();if(position<text.Length && text[position]==']'){position++;return result;}
                for(;;){if(result.Count>=2048)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON_BOUNDS");result.Add(Value(depth+1));White();c=Take();if(c==']')return result;if(c!=',')throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");}
            }
            if(c=='t' && position<=text.Length-3 && text.Substring(position,3)=="rue"){position+=3;return true;}
            if(c=='f' && position<=text.Length-4 && text.Substring(position,4)=="alse"){position+=4;return false;}
            int start=position-1;
            if(c<'0' || c>'9')throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");
            while(position<text.Length && text[position]>='0' && text[position]<='9')position++;
            long number;if((position-start>1 && text[start]=='0') || position-start>16 || !Int64.TryParse(text.Substring(start,position-start),NumberStyles.None,CultureInfo.InvariantCulture,out number) || number>9007199254740991L)
                throw new OwnerFailure("GW_CONFIG_IMAGE_JSON_NUMBER");return number;
        }
        internal static Map Parse(byte[] bytes)
        {
            if(bytes==null || bytes.Length<1 || bytes.Length>1048576)throw new OwnerFailure("GW_CONFIG_IMAGE_JSON_BOUNDS");
            try
            {
                string raw=new UTF8Encoding(false,true).GetString(bytes);if(raw.Length>0 && raw[0]=='\uFEFF')raw=raw.Substring(1);GatewayPackageJson parser=new GatewayPackageJson(raw);object value=parser.Value(0);parser.White();
                if(parser.position!=raw.Length || !(value is Map))throw new OwnerFailure("GW_CONFIG_IMAGE_CANONICAL");return (Map)value;
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_CONFIG_IMAGE_JSON");}
        }
    }

    internal sealed class GatewayConfigurationImageBinding
    {
        internal const string HelperPath="runtime/service/HyperWatch.GatewayConfigurationHelper.exe",OwnerPath="runtime/service/HyperWatch.GatewayOwner.dll";
        internal readonly string HelperSha256,OwnerSha256;internal readonly long HelperBytes,OwnerBytes;
        private static GatewayPackageJson.Map Map(object value){GatewayPackageJson.Map result=value as GatewayPackageJson.Map;if(result==null)throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");return result;}
        private static string Text(GatewayPackageJson.Map map,string key){string result=map.Get(key) as string;if(result==null)throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");return result;}
        private static long Number(GatewayPackageJson.Map map,string key){object result=map.Get(key);if(!(result is long))throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");return (long)result;}
        private static void Flag(GatewayPackageJson.Map map,string key,bool expected){object value=map.Get(key);if(!(value is bool) || (bool)value!=expected)throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");}
        internal GatewayConfigurationImageBinding(byte[] bytes,GatewayBuildIdentity build)
        {
            if(build==null)throw new OwnerFailure("GW_CONFIG_IMAGE_SOURCE");GatewayPackageJson.Map root=GatewayPackageJson.Parse(bytes);
            // The package producer always emits Collector metadata and adds
            // reproducible provenance only for its reproducible build profile.
            List<string> fields=new List<string>(new string[]{"formatVersion","packageVersion","sourceCommit","schemaVersion","nodeEngine","privateNodeRuntime","authBridge","serviceHost","collectorProcess","gatewayOwner","gatewayConfigurationHelper","setupBootstrapper","signing","offlinePrerequisites","releaseVersionResolved","upgradeBaselineVersion","supportedSchemaUpgradeFrom","supportedUpgradeFrom","createdAt","files"});
            foreach(KeyValuePair<string,object> item in root)if(item.Key=="reproducibleBuild"){fields.Add(item.Key);Map(item.Value);}
            root.Keys(fields.ToArray());Map(root.Get("collectorProcess"));
            if(Number(root,"formatVersion")!=1 || Text(root,"packageVersion")!="1.3.9" || Number(root,"schemaVersion")!=9 || Text(root,"sourceCommit")!=build.Commit)throw new OwnerFailure("GW_CONFIG_IMAGE_SOURCE");
            Flag(root,"releaseVersionResolved",true);
            foreach(string key in new string[]{"supportedUpgradeFrom","supportedSchemaUpgradeFrom"}){List<object> versions=root.Get(key) as List<object>;if(versions==null || versions.Count!=0)throw new OwnerFailure("GW_CONFIG_IMAGE_UPGRADE");}
            if(Text(root,"upgradeBaselineVersion")!="1.3.0")throw new OwnerFailure("GW_CONFIG_IMAGE_UPGRADE");
            GatewayPackageJson.Map owner=Map(root.Get("gatewayOwner")),helper=Map(root.Get("gatewayConfigurationHelper"));
            owner.Keys("version","sourceCommit","sourceTree","supervisorSha256","path","sha256","prebuilt","architecture","hostHelperIntegrated","nativeQualified");
            helper.Keys("version","sourceCommit","sourceTree","supervisorSha256","path","sha256","prebuilt","architecture","parentIntegrated","nativeQualified","requiresAdministrator");
            Flag(owner,"hostHelperIntegrated",false);Flag(owner,"nativeQualified",false);Flag(helper,"parentIntegrated",false);Flag(helper,"nativeQualified",false);
            foreach(GatewayPackageJson.Map item in new GatewayPackageJson.Map[]{owner,helper})
            {
                if(Text(item,"version")!="1.3.9.0" || Text(item,"sourceCommit")!=build.Commit || Text(item,"sourceTree")!=build.Tree || Text(item,"supervisorSha256")!=build.SupervisorSha256 || Text(item,"architecture")!="x64")throw new OwnerFailure("GW_CONFIG_IMAGE_SOURCE");Flag(item,"prebuilt",true);
            }
            if(Text(owner,"path")!=OwnerPath || Text(helper,"path")!=HelperPath)throw new OwnerFailure("GW_CONFIG_IMAGE_PATH");Flag(helper,"requiresAdministrator",false);
            HelperSha256=Text(helper,"sha256");OwnerSha256=Text(owner,"sha256");GatewayBundleManifest.Digest(HelperSha256);GatewayBundleManifest.Digest(OwnerSha256);
            List<object> files=root.Get("files") as List<object>;if(files==null || files.Count<2 || files.Count>2048)throw new OwnerFailure("GW_CONFIG_IMAGE_FILES");
            HashSet<string> names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);bool foundHelper=false,foundOwner=false;
            foreach(object value in files)
            {
                GatewayPackageJson.Map file=Map(value);file.Keys("path","sha256","bytes");string path=Text(file,"path"),hash=Text(file,"sha256");long size=Number(file,"bytes");
                GatewayBundleManifest.Digest(hash);if(size<1 || size>8589934592L || path.Length<1 || path.Length>240 || path.IndexOfAny(new char[]{'\\',':','\0','\r','\n'})>=0 || path.StartsWith("/",StringComparison.Ordinal) || path.EndsWith("/",StringComparison.Ordinal) || !names.Add(path))throw new OwnerFailure("GW_CONFIG_IMAGE_FILES");
                foreach(string part in path.Split('/'))if(part=="" || part=="." || part==".." || part.Trim()!=part)throw new OwnerFailure("GW_CONFIG_IMAGE_FILES");
                if(path.Equals(HelperPath,StringComparison.OrdinalIgnoreCase)){if(path!=HelperPath || hash!=HelperSha256)throw new OwnerFailure("GW_CONFIG_IMAGE_FILES");foundHelper=true;HelperBytes=size;}
                if(path.Equals(OwnerPath,StringComparison.OrdinalIgnoreCase)){if(path!=OwnerPath || hash!=OwnerSha256)throw new OwnerFailure("GW_CONFIG_IMAGE_FILES");foundOwner=true;OwnerBytes=size;}
            }
            if(!foundHelper || !foundOwner)throw new OwnerFailure("GW_CONFIG_IMAGE_FILES");
        }
    }
}
