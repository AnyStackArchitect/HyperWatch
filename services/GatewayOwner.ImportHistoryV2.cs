// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.IO;
using System.Text;

namespace HyperWatch.GatewayOwner
{
    // Metadata only. No history format grants native ownership, replay, cleanup
    // or launch authority, even with a complete durable-looking last frame.
    internal sealed class GatewayImportHistoryV2Frame
    {
        internal GatewayImportAttemptFrame Common=new GatewayImportAttemptFrame();
        internal string StorageAcl="",DiskBeforeAcl="",DiskAfterAcl="",ConfigurationNonce="",ConfigurationRequestSha256="";
        internal GatewayImportHistoryV2Frame Copy()
        {return new GatewayImportHistoryV2Frame{Common=Common.Copy(),StorageAcl=StorageAcl,DiskBeforeAcl=DiskBeforeAcl,DiskAfterAcl=DiskAfterAcl,ConfigurationNonce=ConfigurationNonce,ConfigurationRequestSha256=ConfigurationRequestSha256};}
    }
    internal static class GatewayImportHistory
    {
        internal static GatewayImportAttemptFrame Inspect(byte[] image,GatewayImportAttemptPlan plan)
        {
            if(image==null || image.Length<4)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");
            int discriminator=BitConverter.ToInt32(image,0);
            if(discriminator==GatewayImportHistoryV2Log.Magic)return GatewayImportHistoryV2Log.Inspect(image,plan).Common.Copy();
            // Exact legacy frame-length domain, never a fallback after V2 error.
            if(discriminator<4 || discriminator>4096)throw new OwnerFailure("GW_IMPORT_HISTORY_FORMAT");
            return GatewayImportAttemptLog.Inspect(image,plan);
        }
    }
    internal sealed class GatewayImportHistoryV2Log
    {
        internal const int Magic=0x48574a32,MaximumBytes=GatewayImportAttemptLog.MaximumBytes;
        private static readonly string[] Phases={"intent","reserved","attempted","observed-raw","storage-hardening-intent","storage-hardened","configure-intent","registered","initialize-intent","initialized"};
        private readonly byte[] header;private readonly string headerHash;private readonly Stream stream;private readonly Action flush;
        private readonly MemoryStream expected=new MemoryStream();private GatewayImportHistoryV2Frame last;private string previous;private int count;private bool poisoned;
        internal GatewayImportHistoryV2Frame Latest{get{if(last==null)throw new OwnerFailure("GW_IMPORT_HISTORY_EMPTY");return last.Copy();}}
        private static byte[] Header(GatewayImportAttemptPlan plan)
        {
            if(plan==null)throw new OwnerFailure("GW_IMPORT_HISTORY_ARGUMENT");byte[] anchor=plan.Encode();if(anchor.Length<1 || anchor.Length>2048)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");
            using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s)){w.Write(Magic);w.Write(2);w.Write(anchor.Length);w.Write(anchor);w.Flush();return s.ToArray();}
        }
        internal GatewayImportHistoryV2Log(GatewayImportAttemptPlan plan,Stream output,Action durableFlush)
        {
            if(output==null || durableFlush==null || !output.CanRead || !output.CanWrite || !output.CanSeek || output.Length!=0)throw new OwnerFailure("GW_IMPORT_HISTORY_FRESH");
            header=Header(plan);headerHash=GatewayImportAttemptPlan.Hash(header);previous=headerHash;stream=output;flush=durableFlush;
        }
        private static void Text(BinaryWriter w,string value)
        {if(value==null)throw new OwnerFailure("GW_IMPORT_HISTORY_FIELDS");byte[] b=new UTF8Encoding(false,true).GetBytes(value);if(b.Length>128)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");w.Write(b.Length);w.Write(b);}
        private static string Text(BinaryReader r)
        {int n=r.ReadInt32();if(n<0 || n>128 || n>r.BaseStream.Length-r.BaseStream.Position)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");return new UTF8Encoding(false,true).GetString(r.ReadBytes(n));}
        private static string[] Fields(GatewayImportHistoryV2Frame f)
        {if(f==null || f.Common==null)throw new OwnerFailure("GW_IMPORT_HISTORY_FIELDS");GatewayImportAttemptFrame c=f.Common;return new string[]{c.Phase,c.StorageIdentity,c.Registration,c.DiskIdentity,c.KeyGeneration,c.Nonce,c.KeyEnvelopeSha256,f.StorageAcl,f.DiskBeforeAcl,f.DiskAfterAcl,f.ConfigurationNonce,f.ConfigurationRequestSha256};}
        private static byte[] EncodedFields(GatewayImportHistoryV2Frame frame)
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s)){foreach(string text in Fields(frame))Text(w,text);w.Flush();return s.ToArray();}}
        private static void AssertNext(GatewayImportHistoryV2Frame before,GatewayImportHistoryV2Frame after,int index)
        {
            if(index<0 || index>=Phases.Length || after==null || after.Common==null || after.Common.Phase!=Phases[index] || (index==0)!=(before==null))throw new OwnerFailure("GW_IMPORT_HISTORY_PHASE");
            GatewayImportHistoryV2Frame allowed=before==null?new GatewayImportHistoryV2Frame():before.Copy();allowed.Common.Phase=Phases[index];
            if(index==1){GatewayObjectIdentity.Assert(after.Common.StorageIdentity);GatewayBundleManifest.Digest(after.StorageAcl);allowed.Common.StorageIdentity=after.Common.StorageIdentity;allowed.StorageAcl=after.StorageAcl;}
            if(index==3)
            {
                Guid id;if(!Guid.TryParseExact(after.Common.Registration,"B",out id) || id==Guid.Empty || id.ToString("B")!=after.Common.Registration)throw new OwnerFailure("GW_IMPORT_HISTORY_REGISTRATION");
                GatewayObjectIdentity.Assert(after.Common.DiskIdentity);GatewayBundleManifest.Digest(after.DiskBeforeAcl);
                if(after.Common.StorageIdentity.Substring(0,8)!=after.Common.DiskIdentity.Substring(0,8) || after.Common.StorageIdentity.Substring(0,26)==after.Common.DiskIdentity.Substring(0,26))throw new OwnerFailure("GW_IMPORT_HISTORY_IDENTITY");
                allowed.Common.Registration=after.Common.Registration;allowed.Common.DiskIdentity=after.Common.DiskIdentity;allowed.DiskBeforeAcl=after.DiskBeforeAcl;
            }
            if(index==4){GatewayBundleManifest.Digest(after.DiskAfterAcl);allowed.DiskAfterAcl=after.DiskAfterAcl;}
            if(index==6){GatewayBundleManifest.Digest(after.ConfigurationNonce);GatewayBundleManifest.Digest(after.ConfigurationRequestSha256);allowed.ConfigurationNonce=after.ConfigurationNonce;allowed.ConfigurationRequestSha256=after.ConfigurationRequestSha256;}
            if(index==8){GatewayImportAttemptPlan.Uuid(after.Common.KeyGeneration);GatewayBundleManifest.Digest(after.Common.Nonce);GatewayBundleManifest.Digest(after.Common.KeyEnvelopeSha256);allowed.Common.KeyGeneration=after.Common.KeyGeneration;allowed.Common.Nonce=after.Common.Nonce;allowed.Common.KeyEnvelopeSha256=after.Common.KeyEnvelopeSha256;}
            if(!GatewayImportAttemptLog.Equal(EncodedFields(allowed),EncodedFields(after)))throw new OwnerFailure("GW_IMPORT_HISTORY_DRIFT");
        }
        private byte[] Payload(GatewayImportHistoryV2Frame frame)
        {using(MemoryStream s=new MemoryStream())using(BinaryWriter w=new BinaryWriter(s)){w.Write(count+1);Text(w,headerHash);Text(w,previous);w.Write(EncodedFields(frame));w.Flush();return s.ToArray();}}
        internal void Append(GatewayImportHistoryV2Frame value)
        {
            if(poisoned)throw new OwnerFailure("GW_IMPORT_HISTORY_POISONED");
            try
            {
                if(value==null || value.Common==null)throw new OwnerFailure("GW_IMPORT_HISTORY_FIELDS");GatewayImportHistoryV2Frame next=value.Copy();AssertNext(last,next,count);
                byte[] payload=Payload(next),digest;using(System.Security.Cryptography.SHA256 h=System.Security.Cryptography.SHA256.Create())digest=h.ComputeHash(payload);
                using(MemoryStream frame=new MemoryStream())using(BinaryWriter w=new BinaryWriter(frame))
                {
                    w.Write(payload.Length);w.Write(payload);w.Write(digest);w.Flush();byte[] bytes=frame.ToArray();
                    if(stream.Length!=expected.Length || expected.Length+(count==0?header.Length:0)+bytes.Length>MaximumBytes)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");
                    if(count==0)expected.Write(header,0,header.Length);expected.Write(bytes,0,bytes.Length);
                    // Persist exactly the newly appended bytes. No retry after
                    // any unknown write/flush/readback in this instance.
                    stream.Position=stream.Length;if(count==0)stream.Write(header,0,header.Length);stream.Write(bytes,0,bytes.Length);flush();
                }
                byte[] actual=ReadAll(stream);if(!GatewayImportAttemptLog.Equal(actual,expected.ToArray()))throw new OwnerFailure("GW_IMPORT_HISTORY_READBACK");
                last=next;count++;previous=GatewayImportAttemptPlan.Hash(payload);
            }
            catch{poisoned=true;throw;}
        }
        private static byte[] ReadAll(Stream s)
        {if(s.Length<1 || s.Length>MaximumBytes)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");byte[] b=new byte[(int)s.Length];s.Position=0;int offset=0;while(offset<b.Length){int n=s.Read(b,offset,b.Length-offset);if(n==0)throw new OwnerFailure("GW_IMPORT_HISTORY_READBACK");offset+=n;}if(s.Length!=b.Length || s.ReadByte()!=-1)throw new OwnerFailure("GW_IMPORT_HISTORY_READBACK");return b;}
        internal static GatewayImportHistoryV2Frame Inspect(byte[] image,GatewayImportAttemptPlan plan)
        {
            if(image==null || image.Length<13 || image.Length>MaximumBytes || plan==null)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");
            try
            {
                image=(byte[])image.Clone();byte[] expectedHeader=Header(plan);
                using(MemoryStream s=new MemoryStream(image,false))using(BinaryReader r=new BinaryReader(s))using(MemoryStream canonical=new MemoryStream())
                {
                    if(!GatewayImportAttemptLog.Equal(r.ReadBytes(expectedHeader.Length),expectedHeader))throw new OwnerFailure("GW_IMPORT_HISTORY_BINDING");
                    GatewayImportHistoryV2Log replay=new GatewayImportHistoryV2Log(plan,canonical,delegate{});int frames=0;
                    while(s.Position<s.Length)
                    {
                        if(++frames>Phases.Length)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");int size=r.ReadInt32();
                        if(size<1 || size>4096 || size>s.Length-s.Position-32)throw new OwnerFailure("GW_IMPORT_HISTORY_BOUNDS");byte[] payload=r.ReadBytes(size),digest=r.ReadBytes(32),hash;
                        using(System.Security.Cryptography.SHA256 h=System.Security.Cryptography.SHA256.Create())hash=h.ComputeHash(payload);if(!GatewayImportAttemptLog.Equal(hash,digest))throw new OwnerFailure("GW_IMPORT_HISTORY_DIGEST");
                        using(MemoryStream body=new MemoryStream(payload,false))using(BinaryReader fields=new BinaryReader(body))
                        {
                            if(fields.ReadInt32()!=frames || Text(fields)!=replay.headerHash || Text(fields)!=replay.previous)throw new OwnerFailure("GW_IMPORT_HISTORY_CHAIN");
                            string[] v=new string[12];for(int i=0;i<v.Length;i++)v[i]=Text(fields);if(body.Position!=body.Length)throw new OwnerFailure("GW_IMPORT_HISTORY_FORMAT");
                            replay.Append(new GatewayImportHistoryV2Frame{Common=new GatewayImportAttemptFrame{Phase=v[0],StorageIdentity=v[1],Registration=v[2],DiskIdentity=v[3],KeyGeneration=v[4],Nonce=v[5],KeyEnvelopeSha256=v[6]},StorageAcl=v[7],DiskBeforeAcl=v[8],DiskAfterAcl=v[9],ConfigurationNonce=v[10],ConfigurationRequestSha256=v[11]});
                        }
                    }
                    if(frames==0 || !GatewayImportAttemptLog.Equal(image,canonical.ToArray()))throw new OwnerFailure("GW_IMPORT_HISTORY_FORMAT");return replay.Latest;
                }
            }
            catch(OwnerFailure){throw;}catch{throw new OwnerFailure("GW_IMPORT_HISTORY_FORMAT");}
        }
    }
}
