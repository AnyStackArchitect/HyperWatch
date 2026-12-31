// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace HyperWatch.GatewayOwner
{
    // Finite wire input, not an authorization grant. The authenticated Core
    // policy must derive the user and current VM target before calling native
    // IPC. No role, arbitrary JSON, URL, credentials or protocol is accepted.
    internal sealed class GatewayTokenPlan
    {
        internal readonly string User,Connection,Target,Certificate;
        internal readonly int Ttl;
        internal readonly bool Copy,Paste,Print,Drive,Audio,Microphone;
        internal GatewayTokenPlan(string user,string cluster,string vm,string target,string certificate,int ttl,bool copy,bool paste,bool print,bool drive,bool audio,bool microphone)
        {
            User=Text(user,256,false);cluster=Text(cluster,256,true);vm=Text(vm,256,false);
            string name="HyperWatch"+(cluster.Length==0?"":" - "+cluster)+" - "+vm;
            Connection=name.Length<=180?name:name.Substring(0,180);
            // A UTF-16 truncation must never produce a lone surrogate.
            if(Char.IsHighSurrogate(Connection[Connection.Length-1]))Connection=Connection.Substring(0,Connection.Length-1);
            Target=Address(target);Certificate=Fingerprint(certificate);if(ttl<10 || ttl>120)throw new OwnerFailure("GW_TOKEN_TTL");Ttl=ttl;
            Copy=copy;Paste=paste;Print=print;Drive=drive;Audio=audio;Microphone=microphone;
        }
        private static string Text(string value,int maximum,bool empty)
        {
            if(value==null)throw new OwnerFailure("GW_TOKEN_TEXT");value=value.Trim();
            if((!empty && value.Length==0) || value.Length>maximum)throw new OwnerFailure("GW_TOKEN_TEXT");
            foreach(char c in value)if(Char.IsControl(c))throw new OwnerFailure("GW_TOKEN_TEXT");
            try{new UTF8Encoding(false,true).GetByteCount(value);}catch{throw new OwnerFailure("GW_TOKEN_TEXT");}return value;
        }
        // Admin-approved SHA-256 RDP certificate fingerprint in FreeRDP form (HW-21).
        internal static string Fingerprint(string value)
        {
            if(value==null || !Regex.IsMatch(value,"\\Asha256:(?:[0-9a-f]{2}:){31}[0-9a-f]{2}\\z"))throw new OwnerFailure("GW_TOKEN_CERTIFICATE");
            return value;
        }
        internal static string Address(string value)
        {
            if(String.IsNullOrEmpty(value) || value.Length>255 || value!=value.Trim())throw new OwnerFailure("GW_TOKEN_TARGET");
            foreach(char c in value)if(Char.IsWhiteSpace(c) || Char.IsControl(c))throw new OwnerFailure("GW_TOKEN_TARGET");
            IPAddress ip;
            if(IPAddress.TryParse(value,out ip))
            {
                if(ip.AddressFamily==AddressFamily.InterNetworkV6)
                {
                    if(value.IndexOf('%')>=0 || value.IndexOf('[')>=0 || value.IndexOf(']')>=0 || ip.ScopeId!=0)throw new OwnerFailure("GW_TOKEN_TARGET");
                    if(ip.IsIPv4MappedToIPv6)return Address(ip.MapToIPv4().ToString());
                    byte[] b=ip.GetAddressBytes();bool compatible=true;for(int i=0;i<12;i++)if(b[i]!=0)compatible=false;
                    if(compatible || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || IPAddress.IsLoopback(ip))throw new OwnerFailure("GW_TOKEN_TARGET");
                    return ip.ToString().ToLowerInvariant();
                }
                // .NET also accepts legacy numeric/octal/short IPv4 forms.
                // Refuse them instead of silently selecting a different host.
                if(ip.AddressFamily!=AddressFamily.InterNetwork || value!=ip.ToString())throw new OwnerFailure("GW_TOKEN_TARGET");
                byte[] a=ip.GetAddressBytes();if(a[0]==0 || a[0]==127 || a[0]>=224 || (a[0]==169 && a[1]==254))throw new OwnerFailure("GW_TOKEN_TARGET");return ip.ToString();
            }
            // Numeric-looking invalid addresses cannot fall through as DNS.
            if(Regex.IsMatch(value,"\\A[0-9.]+\\z") || !Regex.IsMatch(value,"\\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,253}[A-Za-z0-9])?\\z"))throw new OwnerFailure("GW_TOKEN_TARGET");
            foreach(string label in value.Split('.'))if(label.Length==0 || label.Length>63 || label.StartsWith("-",StringComparison.Ordinal) || label.EndsWith("-",StringComparison.Ordinal))throw new OwnerFailure("GW_TOKEN_TARGET");
            string result=value.ToLowerInvariant();if(result=="localhost" || result.EndsWith(".localhost",StringComparison.Ordinal))throw new OwnerFailure("GW_TOKEN_TARGET");return result;
        }
    }
    // Request age starts before ANY gate wait. Never reset by a key read,
    // witness audit, DPAPI, output copy or retry. No native authorization here.
    internal sealed class GatewayTokenDeadline
    {
        private readonly Stopwatch clock=Stopwatch.StartNew();
        private readonly int budget;
        internal GatewayTokenDeadline():this(5000){}
        internal GatewayTokenDeadline(int remainingMilliseconds)
        {if(remainingMilliseconds<1 || remainingMilliseconds>GatewayHostRequestBudget.TransportMilliseconds)throw new OwnerFailure("GW_TOKEN_DEADLINE");budget=remainingMilliseconds;}
        internal void Check(){if(!clock.IsRunning || clock.ElapsedMilliseconds>=budget)throw new OwnerFailure("GW_TOKEN_DEADLINE");}
        internal IDisposable Enter(object gate)
        {
            Check();int left=checked((int)(budget-clock.ElapsedMilliseconds));if(left<=0 || !Monitor.TryEnter(gate,left))throw new OwnerFailure("GW_TOKEN_DEADLINE");
            try{Check();return new Lease(gate);}catch{Monitor.Exit(gate);throw;}
        }
        private sealed class Lease:IDisposable
        {private object gate;internal Lease(object value){gate=value;}public void Dispose(){if(gate!=null){object value=gate;Monitor.Exit(value);gate=null;}}}
    }
    internal static class GatewayTokenRunningPolicy
    {
        // Necessary state shape only, never a lifetime/startup/source grant.
        internal static void Assert(string phase,string pending,bool running)
        {if(phase!="imported" || pending!="" || !running)throw new OwnerFailure("GW_TOKEN_NOT_RUNNING");}
    }
    internal interface IGatewayTokenBackend
    {
        void AssertLive();byte[] UnprotectBoundKey();long UtcMilliseconds();void AssertUnchanged();
    }
    // Both native issuance and offline fault tests use this exact key lifetime
    // and final-publication ordering. A fake backend grants no native permit.
    internal static class GatewayTokenOperation
    {
        internal static string Run(GatewayTokenPlan plan,IGatewayTokenBackend backend,GatewayTokenDeadline age)
        {
            if(plan==null || backend==null || age==null)throw new OwnerFailure("GW_TOKEN_ARGUMENT");byte[] key=null;
            try
            {
                age.Check();backend.AssertLive();age.Check();key=backend.UnprotectBoundKey();age.Check();backend.AssertLive();age.Check();
                string output=GatewayTokenCipher.Encrypt(plan,key,backend.UtcMilliseconds());
                age.Check();backend.AssertUnchanged();age.Check();backend.AssertLive();age.Check();return output;
            }
            finally{if(key!=null)Array.Clear(key,0,key.Length);}
        }
    }
    internal static class GatewayTokenCipher
    {
        private static void Raw(Stream output,string value){byte[] b=new UTF8Encoding(false,true).GetBytes(value);try{output.Write(b,0,b.Length);}finally{Array.Clear(b,0,b.Length);}}
        private static void Quoted(Stream output,string value)
        {
            Raw(output,"\"");int start=0;
            for(int i=0;i<value.Length;i++)
            {
                char c=value[i];if(c!='\"' && c!='\\' && c>=32)continue;
                if(i>start)Raw(output,value.Substring(start,i-start));
                Raw(output,c=='\"'?"\\\"":c=='\\'?"\\\\":"\\u"+((int)c).ToString("x4",CultureInfo.InvariantCulture));start=i+1;
            }
            if(start<value.Length)Raw(output,value.Substring(start));Raw(output,"\"");
        }
        private static string Bool(bool value){return value?"true":"false";}
        // Only this finite plan can be signed. A plaintext JSON/signing/key
        // getter is deliberately absent. The caller retains and clears key.
        // One guacd drive/printing folder per issued token; equals Node gatewayTransferId.
        internal static string TransferId(GatewayTokenPlan plan,long expires)
        {
            byte[] input=new UTF8Encoding(false,true).GetBytes(plan.User+"\n"+plan.Connection+"\n"+expires.ToString(CultureInfo.InvariantCulture));
            using(SHA256 sha=SHA256.Create()){byte[] hash=sha.ComputeHash(input);StringBuilder text=new StringBuilder(32);for(int i=0;i<16;i++)text.Append(hash[i].ToString("x2",CultureInfo.InvariantCulture));return text.ToString();}
        }
        internal static string Encrypt(GatewayTokenPlan plan,byte[] key,long now)
        {
            if(plan==null || key==null || key.Length!=16 || now<0 || now>9007199254740991L-120000)throw new OwnerFailure("GW_TOKEN_ARGUMENT");
            int nonzero=0;foreach(byte b in key)nonzero|=b;if(nonzero==0)throw new OwnerFailure("GW_TOKEN_KEY");
            byte[] plaintext=null,signature=null,signed=null,encrypted=null;
            using(MemoryStream s=new MemoryStream())
            try
            {
                Raw(s,"{\"username\":");Quoted(s,plan.User);Raw(s,",\"expires\":"+(now+plan.Ttl*1000L).ToString(CultureInfo.InvariantCulture)+",\"connections\":{");Quoted(s,plan.Connection);
                Raw(s,":{\"protocol\":\"rdp\",\"parameters\":{\"hostname\":");Quoted(s,plan.Target);
                Raw(s,",\"port\":\"3389\",\"security\":\"nla\",\"resize-method\":\"display-update\",\"ignore-cert\":\"false\",\"cert-fingerprints\":\""+plan.Certificate+"\",\"disable-copy\":\""+Bool(!plan.Copy)+"\",\"disable-paste\":\""+Bool(!plan.Paste)+"\",\"enable-printing\":\""+Bool(plan.Print)+"\",\"enable-drive\":\""+Bool(plan.Drive)+"\",\"disable-audio\":\""+Bool(!plan.Audio)+"\",\"enable-audio-input\":\""+Bool(plan.Microphone)+"\",\"drive-name\":\"HyperWatch Transfer\",\"drive-path\":\"/var/lib/hyperwatch-gateway/transfer/"+TransferId(plan,now+plan.Ttl*1000L)+"\",\"create-drive-path\":\"true\",\"printer-name\":\"HyperWatch PDF\"}}}}");
                plaintext=s.ToArray();using(HMACSHA256 h=new HMACSHA256(key))signature=h.ComputeHash(plaintext);
                signed=new byte[signature.Length+plaintext.Length];Buffer.BlockCopy(signature,0,signed,0,signature.Length);Buffer.BlockCopy(plaintext,0,signed,signature.Length,plaintext.Length);
                using(Aes aes=Aes.Create())
                {aes.KeySize=128;aes.Mode=CipherMode.CBC;aes.Padding=PaddingMode.PKCS7;aes.Key=key;aes.IV=new byte[16];using(ICryptoTransform cipher=aes.CreateEncryptor())encrypted=cipher.TransformFinalBlock(signed,0,signed.Length);}
                return Convert.ToBase64String(encrypted);
            }
            finally
            {
                foreach(byte[] b in new byte[][]{plaintext,signature,signed,encrypted})if(b!=null)Array.Clear(b,0,b.Length);
                byte[] buffer=s.GetBuffer();Array.Clear(buffer,0,buffer.Length);
            }
        }
    }
}
