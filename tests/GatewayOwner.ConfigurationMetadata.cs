// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;
using HyperWatch.GatewayOwner;
internal static class GatewayConfigurationMetadataOffline
{
    private static int checks;private static void Check(bool value){checks++;if(!value)throw new Exception("CHECK_"+checks);}
    private static bool Fails(Action action){try{action();return false;}catch(OwnerFailure){return true;}}
    private static string Different(string text){return (text[0]=='f'?"e":"f")+text.Substring(1);}
    internal static int Run(string[] args)
    {
        try
        {
            checks=0;string root=args[0],xml=File.ReadAllText(args[1]);
            GatewayBuildIdentity build=new GatewayBuildIdentity(args[3],args[4],args[5]);new GatewayConfigurationImageBinding(File.ReadAllBytes(Path.Combine(root,"PACKAGE-MANIFEST.json")),build);
            foreach(bool dll in new bool[]{false,true})
            {
                string name=dll?"HyperWatch.GatewayOwner":"HyperWatch.GatewayConfigurationHelper";byte[] actual=File.ReadAllBytes(Path.Combine(root,"runtime","service",name+(dll?".dll":".exe")));GatewayConfigurationImageMetadata.AssertAssembly(actual,name,dll,build);checks++;
                foreach(GatewayBuildIdentity wrong in new GatewayBuildIdentity[]{new GatewayBuildIdentity(Different(build.Commit),build.Tree,build.SupervisorSha256),new GatewayBuildIdentity(build.Commit,Different(build.Tree),build.SupervisorSha256),new GatewayBuildIdentity(build.Commit,build.Tree,Different(build.SupervisorSha256))})Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertAssembly(actual,name,dll,wrong);}));
                Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertAssembly(actual,name,!dll,build);}));Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertAssembly(actual,"Other",dll,build);}));
                foreach(string fault in new string[]{"dos","pe","offset","machine","magic","role","cli"})
                {byte[] bad=(byte[])actual.Clone();int pe=BitConverter.ToInt32(bad,60);if(fault=="dos")bad[0]=0;if(fault=="pe")bad[pe]=0;if(fault=="offset")Buffer.BlockCopy(BitConverter.GetBytes(Int32.MaxValue),0,bad,60,4);if(fault=="machine")bad[pe+4]=0;if(fault=="magic")bad[pe+24]=0;if(fault=="role")bad[pe+23]^=0x20;if(fault=="cli"){int optional=BitConverter.ToUInt16(bad,pe+20);int section=pe+24+optional;uint raw=BitConverter.ToUInt32(bad,section+20);for(int i=0;i<Math.Min(512,bad.Length-(int)raw);i++)bad[(int)raw+i]=0;}Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertAssembly(bad,name,dll,build);}));}
                foreach(int length in new int[]{0,63,64,100})Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertAssembly(new byte[length],name,dll,build);}));
            }
            GatewayConfigurationImageMetadata.AssertManifest(Encoding.UTF8.GetBytes(xml));checks++;
            foreach(string bad in new string[]{xml.Replace("asInvoker","requireAdministrator"),xml.Replace("uiAccess=\"false\"","uiAccess=\"true\""),xml.Replace("1.3.9.0","1.3.5.0"),xml.Replace("amd64","x86"),xml.Replace("urn:schemas-microsoft-com:asm.v3","urn:wrong"),xml.Replace("urn:schemas-microsoft-com:asm.v1","urn:wrong"),xml.Replace("</requestedPrivileges>","<requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></requestedPrivileges>"),xml.Replace("</assembly>","<assemblyIdentity version=\"1.3.9.0\" name=\"HyperWatch.GatewayConfigurationHelper\" processorArchitecture=\"amd64\" type=\"win32\"/></assembly>"),xml.Replace("<?xml version=\"1.0\" encoding=\"utf-8\"?>","<!DOCTYPE assembly [<!ENTITY x SYSTEM 'file:///nonexistent'>]>"),xml+"<extra/>",xml.Substring(0,xml.Length/2)})
            {Check(bad!=xml);Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertManifest(Encoding.UTF8.GetBytes(bad));}));}
            Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertManifest(new byte[65537]);}));
            foreach(string directory in new string[]{"valid","duplicate","missing","stale","version"})
            {
                // Distinct test identities avoid ReflectionOnlyLoad's genuine
                // same-identity/different-location restriction. Native Open
                // still hardwires the exact real helper and owner names.
                string name="HyperWatch.ConfigurationMetadata."+directory;byte[] fixture=File.ReadAllBytes(Path.Combine(args[2],directory,name+".exe"));if(directory=="valid"){GatewayConfigurationImageMetadata.AssertAssembly(fixture,name,false,build);checks++;}else Check(Fails(delegate{GatewayConfigurationImageMetadata.AssertAssembly(fixture,name,false,build);}));
            }
            return checks;
        }
        catch{throw;}
    }
}
