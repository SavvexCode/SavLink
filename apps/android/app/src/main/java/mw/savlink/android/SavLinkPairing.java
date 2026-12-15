package mw.savlink.android;

import android.app.Activity;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

final class SavLinkPairing {
    interface Approval { void request(String name,String id,String fingerprint,java.util.function.Consumer<Boolean> result); }
    interface Status { void update(String text); }

    static void listen(Activity activity, AndroidIdentity identity, Approval approval, Status status) {
        new Thread(() -> {
            try (ServerSocket server=new ServerSocket()) {
                server.setReuseAddress(true);
                server.bind(new InetSocketAddress(45823),1); server.setSoTimeout(120000);
                status.update("Pairing listener ready on port 45823");
                try (Socket socket=server.accept()) {
                    socket.setSoTimeout(20000);
                    BufferedReader in=new BufferedReader(new InputStreamReader(socket.getInputStream(),StandardCharsets.UTF_8));
                    BufferedWriter out=new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(),StandardCharsets.UTF_8));
                    String sid=identity.id(), skey=identity.publicKeyHex(), snonce=randomHex();
                    String serverHello="HELLO|1|"+sid+"|"+skey+"|"+snonce;
                    line(out,serverHello);
                    String clientLine=readLine(in);
                    String[] c=clientLine.split("\\|",-1);
                    if(c.length!=5 || !c[0].equals("HELLO") || !c[1].equals("1") ||
                       c[2].length()!=32 || c[3].length()!=130 || c[4].length()!=64)
                        throw new IOException("Invalid pairing identity from PC");
                    String cid=c[2], ckey=c[3], cnonce=c[4];
                    if(cid.equals(sid)) throw new IOException("Cannot pair a device with itself");
                    String transcript="SAVLINK-PAIRING-TRANSCRIPT/1\nSERVER|"+sid+"|"+skey+"|"+snonce+
                        "\nCLIENT|"+cid+"|"+ckey+"|"+cnonce+"\n";
                    String[] sig=readLine(in).split("\\|",-1);
                    if(sig.length!=2 || !sig[0].equals("SIGNATURE") ||
                       !AndroidIdentity.verify(ckey,transcript.getBytes(StandardCharsets.UTF_8),AndroidIdentity.unhex(sig[1])))
                        throw new IOException("PC failed its identity proof");
                    line(out,"SIGNATURE|"+AndroidIdentity.hex(identity.sign(transcript.getBytes(StandardCharsets.UTF_8))));
                    String fp=AndroidIdentity.hex(java.security.MessageDigest.getInstance("SHA-256").digest(AndroidIdentity.unhex(ckey)));
                    status.update("PC identity verified. Waiting for your approval…");
                    CountDownLatch latch=new CountDownLatch(1);
                    boolean[] accepted={false};
                    activity.runOnUiThread(() -> approval.request("Windows PC",cid,fp,value -> {
                        accepted[0]=value; latch.countDown();
                    }));
                    if(!latch.await(120,TimeUnit.SECONDS)) accepted[0]=false;
                    line(out,accepted[0]?"APPROVE|YES":"APPROVE|NO");
                    String[] decision=readLine(in).split("\\|",-1);
                    boolean pcAccepted=decision.length==2 && decision[0].equals("APPROVE") && decision[1].equals("YES");
                    if(!accepted[0] || !pcAccepted) {
                        line(out,"RESULT|REJECTED");
                        throw new IOException("Pairing rejected on one or both devices");
                    }
                    identity.trust(cid,ckey,"Windows PC");
                    line(out,"RESULT|PAIRED");
                    status.update("Paired with Windows PC. Device is now trusted.");
                }
            } catch(Exception e) { status.update("Pairing stopped: "+e.getMessage()); }
        },"SavLink-Pairing").start();
    }

    private static String randomHex() {
        byte[] b=new byte[32]; new SecureRandom().nextBytes(b); return AndroidIdentity.hex(b);
    }
    private static void line(BufferedWriter out,String value) throws IOException {
        out.write(value); out.write("\n"); out.flush();
    }
    private static String readLine(BufferedReader in) throws IOException {
        String value=in.readLine();
        if(value==null || value.length()>512) throw new IOException("Pairing connection closed or message too large");
        return value;
    }
}
