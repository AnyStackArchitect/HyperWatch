// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Text;
using HyperWatch.GatewayOwner;

// Synthetic source/clock/nonces, actual protocol implementation. This fixture
// never loads native authority, opens a named pipe or performs platform work.
internal static class GatewayCoreLifetimeWireFixture
{
    private static byte[] ReadFrame()
    {
        StringBuilder line=new StringBuilder();
        for(int count=0;count<=512;count++){
            int value=Console.In.Read();
            if(value==10)return Encoding.ASCII.GetBytes(line.ToString());
            if(value<0 || value>127 || value==13 || count==512)throw new Exception("OFFLINE_WIRE_INPUT");
            line.Append((char)value);
        }
        throw new Exception("OFFLINE_WIRE_INPUT");
    }
    public static int Main(string[] args)
    {
        if(args.Length!=1 || (args[0]!="--offline" && args[0]!="--authenticated-offline"))return 2;
        bool authenticated=args[0]=="--authenticated-offline";
        try {
            long now=0;int nonce=0;
            GatewayBuildIdentity build=new GatewayBuildIdentity(new string('a',40),new string('b',40),new string('c',64));
            string core=new string('d',64);
            if(authenticated){
                byte[] key=new byte[32];for(int i=0;i<key.Length;i++)key[i]=7;
                try{GatewayCoreAuthentication auth=new GatewayCoreAuthentication(build,new string('e',64));Console.Out.WriteLine(Encoding.ASCII.GetString(auth.Accept(ReadFrame(),key)));Console.Out.Flush();core=auth.CoreNonce;}
                finally{Array.Clear(key,0,key.Length);}
            }
            GatewayCoreProtocol protocol=new GatewayCoreProtocol(build,core,new string('e',64),
                delegate{return now;},delegate{return true;},delegate{return new string(nonce++==0?'f':'1',64);});
            for(int phase=0;phase<2;phase++){
                now=phase*2000;byte[] frame=protocol.Challenge();
                Console.Out.WriteLine(Encoding.ASCII.GetString(frame));Console.Out.Flush();protocol.ConfirmSent();
                protocol.Accept(ReadFrame());protocol.AssertLive();
            }
            Console.Out.WriteLine("{\"verdict\":\"PASS_OFFLINE_CORE_LIFETIME_WIRE\",\"nativeFactoryInvoked\":false,\"namedPipeOpened\":false,\"installed\":false,\"authenticatedFixture\":"+(authenticated?"true":"false")+"}");
            return 0;
        }catch {Console.Error.WriteLine("OFFLINE_WIRE_REJECTED");return 2;}
    }
}
