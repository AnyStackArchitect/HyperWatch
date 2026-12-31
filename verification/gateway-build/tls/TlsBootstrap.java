// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* HyperWatch private gateway bootstrap. AGPL-3.0-only, see repository LICENSE.
 * Runs inside the existing Tomcat JVM; installs no system-wide trust. */
package hyperwatch.gateway;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.DataInputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public final class TlsBootstrap {
    private static SSLSocketFactory configured;
    private TlsBootstrap() { }
    private static void require(boolean value) throws IOException {
        if(!value)throw new IOException("HW_GATEWAY_TLS_INPUT");
    }
    /* The fixed supervisor owns this child's stdin and delivers bytes only
     * after retaining and validating actual Linux file/directory capabilities.
     * No path, descriptor number, environment value or HTTP input is authority.
     * Its original startup lease bounds delivery; EOF precedes any Tomcat load. */
    private static final class Material implements AutoCloseable {
        private byte[] store,password,server,admission;
        public void close() {wipe();}
        void wipe() {
            if(store!=null)Arrays.fill(store,(byte)0);
            if(password!=null)Arrays.fill(password,(byte)0);
            if(server!=null)Arrays.fill(server,(byte)0);
            if(admission!=null)Arrays.fill(admission,(byte)0);
        }
        static Material read(InputStream owned) throws IOException {
            Material value=new Material();
            byte[] magic=new byte[8];
            try(DataInputStream input=new DataInputStream(owned)) {
                input.readFully(magic);
                require(Arrays.equals(magic,new byte[]{'H','W','T','L','S',0,2,0}));
                int length=input.readInt();require(length>0 && length<=16384);
                value.store=new byte[length];input.readFully(value.store);
                require(input.readInt()==64);
                value.password=new byte[64];input.readFully(value.password);
                for(byte item:value.password) {
                    int c=item&255;require((c>='0' && c<='9') || (c>='a' && c<='f'));
                }
                length=input.readInt();require(length>0 && length<=16384);
                value.server=new byte[length];input.readFully(value.server);
                require(input.readInt()==32);
                value.admission=new byte[32];input.readFully(value.admission);
                int any=0;for(byte item:value.admission)any|=item;require(any!=0);
                require(input.read()==-1);
            }
            catch(IOException|RuntimeException|Error failure) {value.close();throw failure;}
            finally {Arrays.fill(magic,(byte)0);}
            return value;
        }
    }
    private static X509Certificate certificate(byte[] encoded) throws Exception {
        ByteArrayInputStream source=new ByteArrayInputStream(encoded);
        X509Certificate cert=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(source);
        require(source.available()==0 && MessageDigest.isEqual(encoded,cert.getEncoded()));
        cert.checkValidity();cert.verify(cert.getPublicKey());
        require(cert.getBasicConstraints()==-1 && cert.getExtendedKeyUsage()!=null
            && cert.getExtendedKeyUsage().equals(Collections.singletonList("1.3.6.1.5.5.7.3.1")));
        return cert;
    }
    private static final class ExactServer implements X509TrustManager {
        private final byte[] encoded;
        ExactServer(X509Certificate actual) throws CertificateException {encoded=actual.getEncoded();}
        public void checkClientTrusted(X509Certificate[] chain,String auth) throws CertificateException {throw new CertificateException("HW_GATEWAY_TLS_CLIENT_DENIED");}
        public void checkServerTrusted(X509Certificate[] chain,String auth) throws CertificateException {
            if(chain==null || chain.length!=1 || chain[0]==null || auth==null || auth.isEmpty()
                    || !MessageDigest.isEqual(encoded,chain[0].getEncoded()))throw new CertificateException("HW_GATEWAY_TLS_PEER");
            chain[0].checkValidity();
        }
        public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[0];}
    }
    public static final class ProtocolFactory extends SSLSocketFactory {
        private final SSLSocketFactory actual;
        public ProtocolFactory(){if(configured==null)throw new IllegalStateException("HW_GATEWAY_TLS_FACTORY");actual=configured;}
        private Socket secure(Socket socket) throws IOException {
            if(!(socket instanceof SSLSocket)){socket.close();throw new IOException("HW_GATEWAY_TLS_SOCKET");}
            try{((SSLSocket)socket).setEnabledProtocols(new String[]{"TLSv1.2","TLSv1.3"});return socket;}
            catch(RuntimeException failure){socket.close();throw new IOException("HW_GATEWAY_TLS_PROTOCOLS");}
        }
        public String[] getDefaultCipherSuites(){return actual.getDefaultCipherSuites();}
        public String[] getSupportedCipherSuites(){return actual.getSupportedCipherSuites();}
        public Socket createSocket() throws IOException{return secure(actual.createSocket());}
        public Socket createSocket(Socket socket,String host,int port,boolean close) throws IOException{return secure(actual.createSocket(socket,host,port,close));}
        public Socket createSocket(String host,int port) throws IOException{return secure(actual.createSocket(host,port));}
        public Socket createSocket(String host,int port,InetAddress local,int bind) throws IOException{return secure(actual.createSocket(host,port,local,bind));}
        public Socket createSocket(InetAddress host,int port) throws IOException{return secure(actual.createSocket(host,port));}
        public Socket createSocket(InetAddress host,int port,InetAddress local,int bind) throws IOException{return secure(actual.createSocket(host,port,local,bind));}
    }
    public static void main(String[] args) {
        char[] password=null;boolean failed=false;
        try(Material material=Material.read(System.in)) {
            require(args.length==0);
            /* Set before any Guacamole/Tomcat lookup or default factory access.
             * An earlier cached/default-provider fallback is rejected below. */
            Security.setProperty("ssl.SocketFactory.provider",ProtocolFactory.class.getName());
            password=new char[64];for(int i=0;i<64;i++)password[i]=(char)(material.password[i]&255);
            KeyStore store=KeyStore.getInstance("PKCS12");store.load(new ByteArrayInputStream(material.store),password);
            require(store.size()==1 && store.containsAlias("guacd-client") && store.isKeyEntry("guacd-client")
                && store.getCertificateChain("guacd-client").length==1);
            X509Certificate client=(X509Certificate)store.getCertificate("guacd-client");client.checkValidity();client.verify(client.getPublicKey());
            require(client.getBasicConstraints()==-1 && client.getExtendedKeyUsage()!=null
                && client.getExtendedKeyUsage().equals(Collections.singletonList("1.3.6.1.5.5.7.3.2")));
            KeyManagerFactory keys=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());keys.init(store,password);
            SSLContext context=SSLContext.getInstance("TLS");context.init(keys.getKeyManagers(),new TrustManager[]{new ExactServer(certificate(material.server))},null);
            SSLContext.setDefault(context);configured=context.getSocketFactory();
            require(SSLContext.getDefault()==context && SSLSocketFactory.getDefault() instanceof ProtocolFactory);
            WebAdmission.install(material.admission);
            Arrays.fill(password,'\0');material.wipe();
            Class<?> bootstrap=Class.forName("org.apache.catalina.startup.Bootstrap");
            Method main=bootstrap.getMethod("main",String[].class);main.invoke(null,(Object)new String[]{"start"});
        }
        catch(Throwable failure){failed=true;}
        finally {if(password!=null)Arrays.fill(password,'\0');}
        if(failed){System.err.println("HW_GATEWAY_TLS_BOOTSTRAP_REJECTED");System.exit(1);}
    }
}
