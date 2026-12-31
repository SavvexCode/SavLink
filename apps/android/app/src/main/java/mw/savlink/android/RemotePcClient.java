package mw.savlink.android;

import org.conscrypt.Conscrypt;
import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;

/** Authenticated, read-only client for a Windows SavLink share. */
final class RemotePcClient implements Closeable {
    static final int PORT=45822, MAX=4*1024*1024, CHUNK=4*1024*1024;
    static final int LIST=10, STAT=11, OPEN=12, READ=13, CLOSE=20;
    private static final String EXPORTER="EXPERIMENTAL-SAVLINK-SESSION-AUTH-v1";
    private final AndroidIdentity identity;
    private SSLSocket socket;
    private DataInputStream in;
    private DataOutputStream out;
    private final String host, expectedId;
    private final int port;
    private boolean broken;
    private long generation=0;
    private long nextRequest=1;
    private volatile boolean closed;

    static final class Entry {
        final String name; final boolean directory; final long size;
        Entry(String n, boolean d, long s){name=n;directory=d;size=s;}
    }

    RemotePcClient(AndroidIdentity identity,String host,int port,String expectedId) throws Exception {
        this.identity=identity; this.host=host; this.port=port; this.expectedId=expectedId;
        connect();
    }

    private void connect() throws IOException {
      try {
        TrustManager[] trust={new X509TrustManager(){
            public java.security.cert.X509Certificate[] getAcceptedIssuers(){return new java.security.cert.X509Certificate[0];}
            public void checkClientTrusted(java.security.cert.X509Certificate[] c,String a){}
            public void checkServerTrusted(java.security.cert.X509Certificate[] c,String a){}
        }};
        SSLContext context=SSLContext.getInstance("TLSv1.3",Conscrypt.newProvider());
        context.init(null,trust,new SecureRandom());
        socket=(SSLSocket)context.getSocketFactory().createSocket();
        socket.connect(new InetSocketAddress(host,port),8000);
        socket.setSoTimeout(30000); socket.setTcpNoDelay(true);
        socket.setEnabledProtocols(new String[]{"TLSv1.3"});
        socket.startHandshake();
        in=new DataInputStream(new BufferedInputStream(socket.getInputStream()));
        out=new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
        authenticate(expectedId);
        broken=false; generation++;
      } catch(Exception e) {
        if(socket!=null)try{socket.close();}catch(Exception ignored){}
        broken=true;
        throw e instanceof IOException?(IOException)e:new IOException(e.getMessage(),e);
      }
    }

    private void authenticate(String expectedId) throws Exception {
        byte[] clientNonce=new byte[32],serverNonce;
        new SecureRandom().nextBytes(clientNonce);
        writeHello(identity.id(),clientNonce);
        String serverId=readHello();
        serverNonce=lastNonce;
        if(!serverId.equals(expectedId))throw new IOException("Connected device identity does not match discovery record.");
        byte[] exporter=Conscrypt.exportKeyingMaterial(socket,EXPORTER,null,32);
        byte[] transcript=transcript(identity.id(),serverId,exporter,clientNonce,serverNonce);
        String pin=identity.trustedKey(serverId);
        if(pin==null)throw new IOException("This PC is not trusted on the phone. Pair devices first.");
        writeBlob(identity.sign(transcript));
        byte[] signature=readBlob();
        if(!AndroidIdentity.verify(pin,transcript,signature))
            throw new IOException("Windows PC identity signature rejected.");
    }
    private byte[] lastNonce;
    private void writeHello(String id,byte[] nonce)throws IOException{
        byte[] b=id.getBytes(StandardCharsets.US_ASCII);
        if(b.length<1||b.length>128)throw new IOException("Invalid local device ID");
        out.writeShort(b.length);out.write(b);out.write(nonce);out.flush();
    }
    private String readHello()throws IOException{
        int n=in.readUnsignedShort();if(n<1||n>128)throw new IOException("Invalid remote device ID");
        byte[] b=new byte[n];in.readFully(b);lastNonce=new byte[32];in.readFully(lastNonce);
        return new String(b,StandardCharsets.US_ASCII);
    }
    private static byte[] transcript(String client,String server,byte[] exporter,byte[] cn,byte[] sn)throws IOException{
        ByteArrayOutputStream b=new ByteArrayOutputStream();DataOutputStream d=new DataOutputStream(b);
        d.write("SAVLINK-SESSION-AUTH-v1".getBytes(StandardCharsets.US_ASCII));d.writeByte(0);
        writeString(d,client);writeString(d,server);d.write(exporter);d.write(cn);d.write(sn);return b.toByteArray();
    }
    private static void writeString(DataOutputStream d,String s)throws IOException{
        byte[] b=s.getBytes(StandardCharsets.US_ASCII);d.writeShort(b.length);d.write(b);
    }
    private void writeBlob(byte[] b)throws IOException{out.writeInt(b.length);out.write(b);out.flush();}
    private byte[] readBlob()throws IOException{
        int n=in.readInt();if(n!=64)throw new IOException("Invalid authentication signature length");
        byte[] b=new byte[n];in.readFully(b);return b;
    }

    synchronized List<Entry> list(String path)throws IOException{
        byte[] request=path==null||path.isEmpty()?new byte[0]:path.replace('\\','/').getBytes(StandardCharsets.UTF_8);
        byte[] p=call(LIST,request);DataInputStream d=new DataInputStream(new ByteArrayInputStream(p));
        long count=Integer.toUnsignedLong(d.readInt());if(count>10000)throw new IOException("Directory contains too many entries.");
        List<Entry> result=new ArrayList<>((int)count);
        for(int i=0;i<count;i++){
            int n=d.readUnsignedShort();if(n>65535)throw new IOException("Invalid entry name");
            byte[] name=new byte[n];d.readFully(name);boolean dir=d.readUnsignedByte()!=0;long size=d.readLong();
            result.add(new Entry(new String(name,StandardCharsets.UTF_8),dir,size));
        }
        if(d.available()!=0)throw new IOException("Directory response contains trailing data.");
        result.sort((a,b)->a.directory==b.directory?a.name.compareToIgnoreCase(b.name):(a.directory?-1:1));
        return result;
    }
    synchronized long openRead(String path)throws IOException{
        ByteArrayOutputStream b=new ByteArrayOutputStream();DataOutputStream d=new DataOutputStream(b);
        byte[] name=path.replace('\\','/').getBytes(StandardCharsets.UTF_8);
        if(name.length>65535)throw new IOException("Path is too long");
        d.writeShort(name.length);d.write(name);d.writeByte(1);d.writeByte(0);
        byte[] p=call(OPEN,b.toByteArray());if(p.length!=8)throw new IOException("Invalid file handle response.");
        return (generation<<32)|new DataInputStream(new ByteArrayInputStream(p)).readLong();
    }
    synchronized byte[] read(long handle,long offset,int length)throws IOException{
        if(length<0||length>CHUNK)throw new IOException("Invalid read size");
        ByteArrayOutputStream b=new ByteArrayOutputStream(20);DataOutputStream d=new DataOutputStream(b);
        if(broken||(handle>>>32)!=generation)throw new IOException("Connection was reset; open the file again");
        d.writeLong(handle&0xffffffffL);d.writeLong(offset);d.writeInt(length);
        return call(READ,b.toByteArray());
    }
    synchronized void closeHandle(long handle)throws IOException{
        if(broken||(handle>>>32)!=generation)return;
        ByteArrayOutputStream b=new ByteArrayOutputStream(8);new DataOutputStream(b).writeLong(handle&0xffffffffL);
        call(CLOSE,b.toByteArray());
    }
    private static final class Refused extends IOException { Refused(String m){super(m);} }

    private byte[] call(int opcode,byte[] payload)throws IOException{
        if(closed)throw new IOException("Connection is closed.");
        boolean safe=opcode==LIST||opcode==STAT||opcode==OPEN;
        for(int attempt=0;;attempt++){
            if(broken){ if(!safe)throw new IOException("Connection was reset; open the file again"); connect(); }
            try { return exchange(opcode,payload); }
            catch(Refused e){ throw e; }
            catch(IOException e){
                broken=true; try{socket.close();}catch(Exception ignored){}
                if(closed||!safe||attempt>0)throw e;
            }
        }
    }
    private byte[] exchange(int opcode,byte[] payload)throws IOException{
        if(payload.length>MAX)throw new IOException("Request is too large.");
        long request=nextRequest++;
        out.write(new byte[]{'S','V','L','K'});out.writeShort(1);out.writeShort(opcode);
        out.writeShort(0);out.writeShort(0);out.writeLong(request);out.writeInt(payload.length);
        out.write(payload);out.flush();
        byte[] h=new byte[24];in.readFully(h);
        if(h[0]!='S'||h[1]!='V'||h[2]!='L'||h[3]!='K'||u16(h,4)!=1||u16(h,8)!=1||u16(h,10)!=0)
            throw new IOException("Invalid SavLink response header.");
        int responseOp=u16(h,6);long responseId=u64(h,12);long n=u32(h,20);
        if(responseId!=request||n>MAX)throw new IOException("Unexpected SavLink response.");
        byte[] response=new byte[(int)n];in.readFully(response);
        if(responseOp==101)throw new Refused(new String(response,StandardCharsets.UTF_8));
        if(responseOp!=100)throw new IOException("Unsupported SavLink response.");
        return response;
    }
    private static int u16(byte[] b,int p){return ((b[p]&255)<<8)|(b[p+1]&255);}
    private static long u32(byte[] b,int p){return ((long)(b[p]&255)<<24)|((long)(b[p+1]&255)<<16)|((long)(b[p+2]&255)<<8)|(b[p+3]&255L);}
    private static long u64(byte[] b,int p){long v=0;for(int i=0;i<8;i++)v=(v<<8)|(b[p+i]&255L);return v;}

    boolean isBroken(){return broken||closed;}
    // Not synchronized: closing must be able to interrupt a request that is waiting.
    @Override public void close(){
        if(closed)return;closed=true;
        final SSLSocket s=socket;
        new Thread(()->{try{s.close();}catch(Exception ignored){}},"SavLink-Close").start();
    }
}
