// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using HyperWatch.GatewayOwner;
internal static class GatewayHostReplyOffline
{
    private static int checks;
    private static void Check(bool value){if(!value)throw new Exception("REPLY_ASSERT_"+checks);checks++;}
    private static void Reject(Action action){try{action();}catch(OwnerFailure){checks++;return;}throw new Exception("REPLY_EXPECTED_REJECT");}
    private sealed class Request:IPipeRequest
    {
        internal bool Complete=true;internal int Count,Ends,Cancels;
        public bool Ready(int milliseconds){return Complete;}public int End(){Ends++;return Count;}public void Cancel(){Cancels++;}public void Dispose(){}
    }
    private sealed class Driver:IPipeDriver
    {
        internal readonly List<byte[]> Writes=new List<byte[]>();internal Request Pending;internal Action Beginning;internal bool Closed,FailCloseAfter;internal int CloseFailures,Closes,Begins;
        public IPipeRequest Begin(bool write,byte[] bytes,int count){Check(write);Begins++;if(Closed)throw new IOException("CLOSED");byte[] copy=new byte[count];Buffer.BlockCopy(bytes,0,copy,0,count);Writes.Add(copy);if(Beginning!=null)Beginning();Request result=Pending??new Request{Count=count};return result;}
        public void Close(){Closes++;if(CloseFailures-->0){if(FailCloseAfter)Closed=true;throw new IOException("CLOSE_UNKNOWN");}Closed=true;}
    }
    private static byte[] Body(int length=11){return Encoding.UTF8.GetBytes(length==11?"{\"ok\":true}\n":new string('a',length-1)+"\n");}
    public static int Main(string[] args)
    {
        if(args.Length!=1 || args[0]!="--offline")return 2;
        try{
            int baseline=GatewayHostReplyTransfer.RetainedCount;
            Driver valid=new Driver();byte[] original=Body(),saved=(byte[])original.Clone();GatewayHostReplyTransfer reply=new GatewayHostReplyTransfer(valid,delegate{});
            valid.Beginning=delegate{Array.Clear(original,0,original.Length);};reply.Write(original);Check(reply.Written && valid.Writes.Count==1 && Convert.ToBase64String(valid.Writes[0])==Convert.ToBase64String(saved));
            Reject(delegate{reply.Write(Body());});reply.Dispose();reply.Dispose();Check(valid.Closed && valid.Closes==1 && valid.Writes.Count==1);
            foreach(int length in new int[]{4096,4097,262144}){
                Driver driver=new Driver();GatewayHostReplyTransfer output=new GatewayHostReplyTransfer(driver,delegate{});output.Write(Body(length));int total=0;foreach(byte[] frame in driver.Writes)total+=frame.Length;
                Check(output.Written && total==length && driver.Writes.Count==(length+4095)/4096);output.Dispose();Check(driver.Closed);
            }
            Driver late=new Driver();GatewayHostReplyTransfer expired=new GatewayHostReplyTransfer(late,delegate{System.Threading.Thread.Sleep(5100);});Reject(delegate{expired.Write(Body());});Check(late.Begins==0 && !expired.Written);expired.Dispose();
            foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[]{10},new byte[]{65},new byte[]{65,13,10},new byte[]{65,10,65,10},new byte[]{0,10},new byte[]{255,10},new byte[262145]}){
                Driver driver=new Driver();GatewayHostReplyTransfer output=new GatewayHostReplyTransfer(driver,delegate{});Reject(delegate{output.Write(bad);});Check(driver.Begins==0 && !output.Written);output.Dispose();Check(driver.Closed);
            }
            foreach(int denied in new int[]{1,2}){
                int guards=0;Driver driver=new Driver();GatewayHostReplyTransfer output=new GatewayHostReplyTransfer(driver,delegate{if(++guards==denied)throw new OwnerFailure("FAKE_DENY");});
                Reject(delegate{output.Write(Body(5001));});Check(driver.Begins==(denied==1?0:1) && !output.Written);int before=driver.Writes.Count;output.Dispose();Check(driver.Writes.Count==before && driver.Closed);
            }
            foreach(bool after in new bool[]{false,true}){
                Driver driver=new Driver{CloseFailures=1,FailCloseAfter=after};GatewayHostReplyTransfer output=new GatewayHostReplyTransfer(driver,delegate{});output.Write(Body());Reject(output.Dispose);
                Check(GatewayHostReplyTransfer.RetainedCount==baseline+1 && driver.Writes.Count==1);output.Dispose();Check(driver.Closes==2 && driver.Writes.Count==1 && GatewayHostReplyTransfer.RetainedCount==baseline);
            }
            Driver pending=new Driver{Pending=new Request{Complete=false,Count=12}};GatewayHostReplyTransfer held=new GatewayHostReplyTransfer(pending,delegate{});
            Reject(delegate{held.Write(Body());});Reject(held.Dispose);Check(!held.Written && !pending.Closed && pending.Pending.Ends==0 && GatewayHostReplyTransfer.RetainedCount==baseline+1);
            pending.Pending.Complete=true;held.Dispose();Check(pending.Pending.Ends==1 && pending.Closed && pending.Writes.Count==1 && GatewayHostReplyTransfer.RetainedCount==baseline);
            Driver reentrant=new Driver();GatewayHostReplyTransfer closing=null;bool closeHeld=false;
            closing=new GatewayHostReplyTransfer(reentrant,delegate{try{closing.Dispose();}catch(OwnerFailure){closeHeld=true;}});Reject(delegate{closing.Write(Body());});Check(closeHeld && reentrant.Begins==0);closing.Dispose();Check(reentrant.Closes==1);
            Reject(delegate{NativeGatewayHostReply.Create(null,null,null);});
            BindingFlags fields=BindingFlags.Instance|BindingFlags.NonPublic;NativeGatewayHostReply used=(NativeGatewayHostReply)System.Runtime.Serialization.FormatterServices.GetUninitializedObject(typeof(NativeGatewayHostReply));
            typeof(NativeGatewayHostReply).GetField("submitted",fields).SetValue(used,1);Reject(delegate{used.Write(Body());});
            Check(!typeof(NativeGatewayHostReply).IsPublic && GatewayHostReplyTransfer.RetainedCount==baseline);
            Console.WriteLine("{\"verdict\":\"PASS_OFFLINE_HOST_REPLY_CUSTODY_ONLY\",\"checks\":"+checks+",\"actualPipeOpened\":false,\"nativeClaimIssued\":false,\"platformChanged\":false}");return 0;
        }catch(Exception error){Console.Error.WriteLine(error);return 2;}
    }
}
