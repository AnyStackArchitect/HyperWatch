// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HyperWatch.GatewayOwner
{
    // Pure codec, never authority. The eventual native caller must obtain ALL
    // fields from its actual live permit, authenticated key history and exact
    // current startup receipt. No IPC signing/derivation payload is accepted.
    // SHA256 output inherits the existing 128-bit master key's security strength.
    internal static class GatewayWebAdmissionCipher
    {
        internal static byte[] Derive(OwnerBinding binding,string generation,string session,string webCertificateSha256,byte[] key)
        {
            if(binding==null || key==null || key.Length!=16)throw new OwnerFailure("GW_WEB_ADMISSION_ARGUMENT");
            int any=0;foreach(byte item in key)any|=item;if(any==0)throw new OwnerFailure("GW_WEB_ADMISSION_KEY");
            Guid id;
            if(!Guid.TryParseExact(generation,"D",out id) || id.ToString("D")!=generation || generation[14]!='4' || "89ab".IndexOf(generation[19])<0)
                throw new OwnerFailure("GW_WEB_ADMISSION_GENERATION");
            foreach(string digest in new string[]{session,webCertificateSha256})
                if(!Regex.IsMatch(digest ?? "","\\A[0-9a-f]{64}\\z"))throw new OwnerFailure("GW_WEB_ADMISSION_CONTEXT");
            string[] fields={"HyperWatch/1.3.7/schema9/Core-to-Tomcat-admission/v1",binding.InstallationId,binding.SourceCommit,
                binding.SourceTree,binding.BundleSha256,binding.OwnerSid,generation,session,webCertificateSha256};
            byte[] context=Encoding.ASCII.GetBytes(String.Join("\0",fields)+"\0");
            try{using(HMACSHA256 hmac=new HMACSHA256(key))return hmac.ComputeHash(context);}
            finally{Array.Clear(context,0,context.Length);}
        }
    }
}
