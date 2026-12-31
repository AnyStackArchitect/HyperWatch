// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Xml;
namespace HyperWatch.GatewayOwner
{
    internal static class GatewayConfigurationImageMetadata
    {
        internal static void AssertAssembly(byte[] bytes,string name,bool dll,GatewayBuildIdentity build)
        {
            try
            {
                if(bytes==null || bytes.Length<64 || bytes.Length>16777216 || build==null)throw new OwnerFailure("GW_CONFIG_IMAGE_PE");int pe=BitConverter.ToInt32(bytes,60);
                if(pe<64 || pe>bytes.Length-26 || bytes[0]!=77 || bytes[1]!=90 || BitConverter.ToUInt32(bytes,pe)!=17744 || BitConverter.ToUInt16(bytes,pe+4)!=0x8664 || BitConverter.ToUInt16(bytes,pe+24)!=0x20b || ((BitConverter.ToUInt16(bytes,pe+22)&0x2000)!=0)!=dll)throw new OwnerFailure("GW_CONFIG_IMAGE_PE");
                // Metadata-only context: no entry point, type initializer or
                // attribute constructor is executed from the inspected image.
                Assembly assembly=Assembly.ReflectionOnlyLoad(bytes);AssemblyName identity=assembly.GetName();
                if(identity.Name!=name || identity.Version.ToString()!="1.3.9.0")throw new OwnerFailure("GW_CONFIG_IMAGE_VERSION");
                Dictionary<string,string> fields=new Dictionary<string,string>(StringComparer.Ordinal);
                foreach(CustomAttributeData item in CustomAttributeData.GetCustomAttributes(assembly))
                {
                    if(item.AttributeType.FullName!=typeof(AssemblyMetadataAttribute).FullName || item.AttributeType.Assembly.FullName!=typeof(AssemblyMetadataAttribute).Assembly.FullName)continue;
                    if(item.ConstructorArguments.Count!=2)throw new OwnerFailure("GW_CONFIG_IMAGE_SOURCE");
                    string key=item.ConstructorArguments[0].Value as string,value=item.ConstructorArguments[1].Value as string;
                    if(key!="HyperWatch.SourceCommit" && key!="HyperWatch.SourceTree" && key!="HyperWatch.SupervisorSha256")continue;
                    if(fields.ContainsKey(key))throw new OwnerFailure("GW_CONFIG_IMAGE_SOURCE");fields.Add(key,value);
                }
                if(fields.Count!=3 || fields["HyperWatch.SourceCommit"]!=build.Commit || fields["HyperWatch.SourceTree"]!=build.Tree || fields["HyperWatch.SupervisorSha256"]!=build.SupervisorSha256)throw new OwnerFailure("GW_CONFIG_IMAGE_SOURCE");
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_CONFIG_IMAGE_METADATA");}
        }
        internal static void AssertManifest(byte[] bytes)
        {
            if(bytes==null || bytes.Length<1 || bytes.Length>65536)throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");
            try
            {
                XmlReaderSettings settings=new XmlReaderSettings();settings.DtdProcessing=DtdProcessing.Prohibit;settings.XmlResolver=null;settings.MaxCharactersInDocument=65536;
                using(MemoryStream stream=new MemoryStream(bytes,false))using(XmlReader reader=XmlReader.Create(stream,settings))
                {
                    XmlDocument xml=new XmlDocument();xml.XmlResolver=null;xml.Load(reader);XmlNamespaceManager ns=new XmlNamespaceManager(xml.NameTable);ns.AddNamespace("a1","urn:schemas-microsoft-com:asm.v1");ns.AddNamespace("a3","urn:schemas-microsoft-com:asm.v3");
                    XmlNodeList identities=xml.SelectNodes("/a1:assembly/a1:assemblyIdentity",ns),levels=xml.SelectNodes("/a1:assembly/a3:trustInfo/a3:security/a3:requestedPrivileges/a3:requestedExecutionLevel",ns);
                    if(identities.Count!=1 || levels.Count!=1 || xml.SelectNodes("//*[local-name()='assemblyIdentity']").Count!=1 || xml.SelectNodes("//*[local-name()='requestedExecutionLevel']").Count!=1 || xml.SelectNodes("//*[local-name()='trustInfo']").Count!=1)throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");
                    XmlElement identity=identities[0] as XmlElement,level=levels[0] as XmlElement;
                    if(identity==null || level==null || identity.GetAttribute("version")!="1.3.9.0" || identity.GetAttribute("name")!="HyperWatch.GatewayConfigurationHelper" || identity.GetAttribute("processorArchitecture")!="amd64" || identity.GetAttribute("type")!="win32" || level.GetAttribute("level")!="asInvoker" || level.GetAttribute("uiAccess")!="false")throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_CONFIG_IMAGE_MANIFEST");}
        }
    }
}
