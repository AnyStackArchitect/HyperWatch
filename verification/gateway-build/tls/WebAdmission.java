// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* HyperWatch private gateway admission. AGPL-3.0-only, see repository LICENSE. */
package hyperwatch.gateway;

import java.util.Enumeration;

/* A process/current-worker transport capability only. This never authenticates
 * a Windows user or authorizes a VM. Core must enforce both and own/revoke every
 * HTTP/session/upgrade/tunnel. Not usable before fixed bootstrap installation. */
public final class WebAdmission {
    private static volatile byte[] expected;
    private static boolean attempted;
    private WebAdmission(){}
    static synchronized void install(byte[] value) {
        if(attempted)throw new IllegalStateException("HW_GATEWAY_ADMISSION_ONCE");
        attempted=true;
        if(value==null || value.length!=32)throw new IllegalArgumentException("HW_GATEWAY_ADMISSION_INPUT");
        int any=0;for(byte item:value)any|=item;
        if(any==0)throw new IllegalArgumentException("HW_GATEWAY_ADMISSION_INPUT");
        expected=value.clone();
    }
    public static boolean permits(boolean secure,Enumeration<String> values) {
        byte[] actual=expected;
        if(!secure || actual==null || values==null || !values.hasMoreElements())return false;
        String value=values.nextElement();
        if(values.hasMoreElements() || value==null || value.length()!=64)return false;
        int difference=0;
        for(int i=0;i<32;i++) {
            int high=digit(value.charAt(i*2)),low=digit(value.charAt(i*2+1));
            difference|=high>>31;difference|=low>>31;
            difference|=((high<<4)|low)^(actual[i]&255);
        }
        return difference==0;
    }
    private static int digit(char value) {
        if(value>='0' && value<='9')return value-'0';
        if(value>='a' && value<='f')return value-'a'+10;
        return -1;
    }
}
