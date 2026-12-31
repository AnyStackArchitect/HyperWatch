// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using HyperWatch.GatewayOwner;
internal static class GatewayConfigurationResourceOffline
{
    private static int checks;private static void Check(bool value){checks++;if(!value)throw new Exception("RESOURCE_CHECK_"+checks);}
    private static bool Fails(Action action){try{action();return false;}catch(OwnerFailure){return true;}}
    private sealed class Backend : IGatewayConfigurationResource
    {
        internal string Fault="";internal bool After,Opened,Closed;internal int Faults=1,OpenCalls,CloseEffects;internal byte[] Bytes=new byte[]{7,8};internal bool MutateOnClose;
        private void Step(string name,Action effect)
        {bool fail=Fault==name && Faults-->0;if(fail && !After)throw new OwnerFailure("RESOURCE_BEFORE");if(effect!=null)effect();if(fail && After)throw new OwnerFailure("RESOURCE_AFTER");}
        public void Open(){OpenCalls++;Step("open",delegate{Opened=true;});}
        public byte[] Read(){Step("read",null);if(!Opened)throw new OwnerFailure("RESOURCE_NOT_OPEN");return Bytes;}
        public void Close(){if(Closed)return;Step("close",delegate{if(Opened){CloseEffects++;Opened=false;}Closed=true;if(MutateOnClose)Array.Clear(Bytes,0,Bytes.Length);});}
    }
    internal static int Run()
    {
        checks=0;Backend good=new Backend{MutateOnClose=true};GatewayConfigurationResource reader=new GatewayConfigurationResource(good);byte[] bytes=reader.ReadAndClose();Check(bytes[0]==7 && good.Bytes[0]==0 && good.Closed && good.CloseEffects==1);reader.Dispose();Check(good.CloseEffects==1);Check(Fails(delegate{reader.ReadAndClose();}));
        foreach(bool after in new bool[]{false,true})foreach(string phase in new string[]{"open","read","close"})
        {
            Backend backend=new Backend{Fault=phase,After=after};GatewayConfigurationResource held=new GatewayConfigurationResource(backend);Check(Fails(delegate{held.ReadAndClose();}));Check(backend.OpenCalls==1);Check(Fails(delegate{held.ReadAndClose();}));
            if(phase=="close" && !after)Check(backend.Opened && !backend.Closed && backend.CloseEffects==0);
            backend.Fault="";held.Dispose();Check(backend.Closed && !backend.Opened && backend.CloseEffects==(phase=="open" && !after?0:1));held.Dispose();Check(backend.CloseEffects<=1);
        }
        foreach(byte[] bad in new byte[][]{null,new byte[0],new byte[65537]})
        {Backend backend=new Backend{Bytes=bad};GatewayConfigurationResource held=new GatewayConfigurationResource(backend);Check(Fails(delegate{held.ReadAndClose();}));Check(backend.Opened && !backend.Closed);held.Dispose();Check(backend.Closed && backend.CloseEffects==1);}
        Check(Fails(delegate{new GatewayConfigurationResource(null);}));return checks;
    }
}
