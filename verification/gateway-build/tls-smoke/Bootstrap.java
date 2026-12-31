// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* TEST ONLY: disposable Linux smoke classpath, never the exported rootfs.
 * Actual production TlsBootstrap.main installs the real private SSL context
 * before loading this fixed stand-in. The Guacamole socket is the signed WAR's
 * actual class, exercising its default factory/read/write path in that JVM. */
package org.apache.catalina.startup;

import org.apache.guacamole.net.GuacamoleSocket;
import org.apache.guacamole.net.SSLGuacamoleSocket;
import org.apache.guacamole.protocol.GuacamoleInstruction;
import hyperwatch.gateway.TlsBootstrap;
import hyperwatch.gateway.WebAdmission;

public final class Bootstrap {
    private Bootstrap() { }
    private static void origin(Class<?> type,String path) throws Exception {
        String actual=new java.io.File(type.getProtectionDomain().getCodeSource().getLocation().toURI()).getCanonicalPath();
        if(!actual.equals(path))throw new IllegalStateException("SMOKE_CLASS_ORIGIN");
    }
    private static Thread readerDiagnostic(GuacamoleSocket socket) {
        // Observe fixed test-only metadata after six seconds, before the
        // existing eight-second parent timeout. Never print buffers or secrets.
        // Cross-thread usedLength is a best-effort diagnostic snapshot, never
        // a definitive receive-state proof or a qualification assertion.
        Thread diagnostic=new Thread(()->{
            try {
                Thread.sleep(6000);
                Object reader=socket.getReader();
                java.lang.reflect.Field used=reader.getClass().getDeclaredField("usedLength");
                used.setAccessible(true);
                int length=used.getInt(reader);
                System.err.println(length==0?"SMOKE_TLS_DIAG_READER_EMPTY":"SMOKE_TLS_DIAG_READER_PARTIAL");
            }
            catch(InterruptedException expected){Thread.currentThread().interrupt();}
            catch(ReflectiveOperationException failure){System.err.println("SMOKE_TLS_DIAG_UNAVAILABLE");}
        },"synthetic-tls-reader-diagnostic");
        diagnostic.setDaemon(true);diagnostic.start();return diagnostic;
    }
    public static void main(String[] args) throws Exception {
        if(args.length!=1 || !args[0].equals("start"))throw new IllegalArgumentException("SMOKE_BOOTSTRAP_ARGS");
        origin(Bootstrap.class,"/tls-smoke-probe.jar");
        origin(TlsBootstrap.class,"/opt/hyperwatch-gateway/hyperwatch-bootstrap.jar");
        origin(WebAdmission.class,"/opt/hyperwatch-gateway/hyperwatch-bootstrap.jar");
        origin(SSLGuacamoleSocket.class,"/var/lib/hyperwatch-gateway/tomcat/webapps/guacamole/WEB-INF/lib/guacamole-common-1.6.0.jar");
        if(!(javax.net.ssl.SSLSocketFactory.getDefault() instanceof TlsBootstrap.ProtocolFactory))
            throw new IllegalStateException("SMOKE_PRODUCTION_TLS_FACTORY");
        // The signed WAR's socket logs its connect/close lifecycle to stdout
        // through Logback's default test-JVM configuration. Silence only that
        // logger in this disposable probe so stdout remains the exact receipt.
        // Production Tomcat logging and every TLS/protocol assertion stay intact.
        org.slf4j.Logger lifecycle=org.slf4j.LoggerFactory.getLogger(SSLGuacamoleSocket.class);
        if(!(lifecycle instanceof ch.qos.logback.classic.Logger))throw new IllegalStateException("SMOKE_LOG_PROVIDER");
        ((ch.qos.logback.classic.Logger)lifecycle).setLevel(ch.qos.logback.classic.Level.OFF);
        System.err.println("SMOKE_TLS_STAGE_CONNECT");
        GuacamoleSocket socket=new SSLGuacamoleSocket("127.0.0.1",4822);
        Thread diagnostic=null;
        try {
            System.err.println("SMOKE_TLS_STAGE_WRITE_SELECT");
            socket.getWriter().writeInstruction(new GuacamoleInstruction("select","rdp"));
            java.lang.reflect.Field field=SSLGuacamoleSocket.class.getDeclaredField("sock");
            field.setAccessible(true);
            javax.net.ssl.SSLSocket transport=(javax.net.ssl.SSLSocket)field.get(socket);
            String protocol=transport.getSession().getProtocol();
            if(protocol.equals("TLSv1.3"))System.err.println("SMOKE_TLS_DIAG_PROTOCOL_TLS13");
            else if(protocol.equals("TLSv1.2"))System.err.println("SMOKE_TLS_DIAG_PROTOCOL_TLS12");
            else throw new IllegalStateException("SMOKE_TLS_PROTOCOL");
            System.err.println("SMOKE_TLS_STAGE_READ_ARGS");
            diagnostic=readerDiagnostic(socket);
            GuacamoleInstruction reply=socket.getReader().readInstruction();
            System.err.println("SMOKE_TLS_STAGE_READ_RETURNED");
            if(reply==null || !reply.getOpcode().equals("args") || !reply.getArgs().contains("hostname"))
                throw new IllegalStateException("SMOKE_REAL_GUACAMOLE_TLS_RDP_SELECT");
        }
        finally {
            if(diagnostic!=null)diagnostic.interrupt();
            System.err.println("SMOKE_TLS_STAGE_CLOSE_BEGIN");
            socket.close();
            System.err.println("SMOKE_TLS_STAGE_CLOSE_RETURNED");
        }
        System.err.println("SMOKE_TLS_STAGE_COMPLETE");
        System.out.println("PASS_REAL_JAVA_GUACAMOLE_DEFAULT_CONTEXT_TLS_RDP_SELECT");
    }
}
