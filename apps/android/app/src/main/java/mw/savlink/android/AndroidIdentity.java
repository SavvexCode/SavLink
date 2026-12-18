package mw.savlink.android;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.*;
import java.util.*;
import javax.net.ssl.*;
import org.conscrypt.Conscrypt;
import javax.security.auth.x500.X500Principal;

final class AndroidIdentity {
    private static final String EC_ALIAS = "savlink-device-signing-v1";
    private static final String TLS_ALIAS = "savlink-tls-server-ec-v1";
    private final Context context;
    private final KeyStore store;

    AndroidIdentity(Context context) throws Exception {
        this.context = context.getApplicationContext();
        store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        ensureEcKey();
    }

    String id() {
        var prefs = context.getSharedPreferences("savlink", Context.MODE_PRIVATE);
        String id = prefs.getString("device_id", null);
        if (id == null) {
            id = UUID.randomUUID().toString().replace("-", "");
            prefs.edit().putString("device_id", id).apply();
        }
        return id;
    }

    private void ensureEcKey() throws Exception {
        if (store.containsAlias(EC_ALIAS)) return;
        KeyPairGenerator gen = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        gen.initialize(new KeyGenParameterSpec.Builder(EC_ALIAS,
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256).build());
        gen.generateKeyPair();
        store.load(null);
    }

    String publicKeyHex() throws Exception {
        ECPublicKey key = (ECPublicKey) store.getCertificate(EC_ALIAS).getPublicKey();
        byte[] out = new byte[65];
        out[0] = 4;
        put32(key.getW().getAffineX(), out, 1);
        put32(key.getW().getAffineY(), out, 33);
        return hex(out);
    }

    String fingerprint() throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(unhex(publicKeyHex())));
    }

    byte[] sign(byte[] message) throws Exception {
        PrivateKey key = (PrivateKey) store.getKey(EC_ALIAS, null);
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(message);
        return derToRaw(signer.sign());
    }

    static boolean verify(String publicHex, byte[] message, byte[] rawSignature) {
        try {
            byte[] point = unhex(publicHex);
            if (point.length != 65 || point[0] != 4 || rawSignature.length != 64) return false;
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
            ECPoint w = new ECPoint(new BigInteger(1, Arrays.copyOfRange(point, 1, 33)),
                                    new BigInteger(1, Arrays.copyOfRange(point, 33, 65)));
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, spec));
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(key);
            verifier.update(message);
            return verifier.verify(rawToDer(rawSignature));
        } catch (Exception e) { return false; }
    }

    static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format(Locale.ROOT, "%02x", b & 255));
        return out.toString();
    }

    static byte[] unhex(String value) {
        if (value == null || (value.length() & 1) != 0) throw new IllegalArgumentException("Invalid hex");
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    private static void put32(BigInteger n, byte[] out, int offset) {
        byte[] value = n.toByteArray();
        int start = value.length > 32 ? value.length - 32 : 0;
        int count = value.length - start;
        System.arraycopy(value, start, out, offset + 32 - count, count);
    }

    private static byte[] derToRaw(byte[] der) throws Exception {
        int p = 0;
        if ((der[p++] & 255) != 0x30) throw new GeneralSecurityException("Bad ECDSA signature");
        int seqLen = der[p++] & 255;
        if (seqLen > 127) { int n = seqLen & 127; p += n; }
        if ((der[p++] & 255) != 2) throw new GeneralSecurityException("Bad ECDSA r");
        int rl = der[p++] & 255; byte[] r = Arrays.copyOfRange(der, p, p + rl); p += rl;
        if ((der[p++] & 255) != 2) throw new GeneralSecurityException("Bad ECDSA s");
        int sl = der[p++] & 255; byte[] s = Arrays.copyOfRange(der, p, p + sl);
        byte[] out = new byte[64]; copyInteger(r, out, 0); copyInteger(s, out, 32); return out;
    }

    private static void copyInteger(byte[] src, byte[] dst, int offset) {
        int start = src.length > 32 ? src.length - 32 : 0;
        int len = src.length - start;
        System.arraycopy(src, start, dst, offset + 32 - len, len);
    }

    private static byte[] rawToDer(byte[] raw) {
        byte[] r = derInteger(Arrays.copyOfRange(raw, 0, 32));
        byte[] s = derInteger(Arrays.copyOfRange(raw, 32, 64));
        int len = 2 + r.length + 2 + s.length;
        ByteBuffer b = ByteBuffer.allocate(2 + len);
        b.put((byte) 0x30).put((byte) len).put((byte) 2).put((byte) r.length).put(r);
        b.put((byte) 2).put((byte) s.length).put(s);
        return b.array();
    }

    private static byte[] derInteger(byte[] v) {
        int i = 0; while (i < v.length - 1 && v[i] == 0 && (v[i + 1] & 0x80) == 0) i++;
        byte[] x = Arrays.copyOfRange(v, i, v.length);
        if ((x[0] & 0x80) != 0) { byte[] y = new byte[x.length + 1]; System.arraycopy(x, 0, y, 1, x.length); x = y; }
        return x;
    }

    synchronized SSLContext serverTlsContext() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        final PrivateKey tlsKey = kp.getPrivate();
        final X509Certificate tlsCert = generateSelfSignedEcCert(kp);

        X509ExtendedKeyManager tlsKeyManager = new X509ExtendedKeyManager() {
            @Override public String[] getClientAliases(String k, Principal[] p) { return null; }
            @Override public String chooseClientAlias(String[] k, Principal[] p, Socket s) { return null; }
            @Override public String[] getServerAliases(String k, Principal[] p) { return new String[]{"ephemeral"}; }
            @Override public String chooseServerAlias(String k, Principal[] p, Socket s) { return "ephemeral"; }
            @Override public String chooseEngineServerAlias(String k, Principal[] p, SSLEngine e) { return "ephemeral"; }
            @Override public X509Certificate[] getCertificateChain(String a) {
                return "ephemeral".equals(a) ? new X509Certificate[]{tlsCert} : null;
            }
            @Override public PrivateKey getPrivateKey(String a) {
                return "ephemeral".equals(a) ? tlsKey : null;
            }
        };

        TrustManager[] trust = { new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            public void checkClientTrusted(X509Certificate[] c, String a) {}
            public void checkServerTrusted(X509Certificate[] c, String a) {}
        }};

        SSLContext ssl = SSLContext.getInstance("TLSv1.3", Conscrypt.newProvider());
        ssl.init(new KeyManager[]{tlsKeyManager}, trust, new SecureRandom());
        return ssl;
    }

    private static X509Certificate generateSelfSignedEcCert(KeyPair kp) throws Exception {
        // Minimal valid X.509 v3 DER certificate signed with SHA256withECDSA
        byte[] serial = new byte[]{0x02, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
        byte[] sigAlg = new byte[]{0x30, 0x0a, 0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x04, 0x03, 0x02};
        // CN=SavLink
        byte[] name = new byte[]{
            0x30, 0x12, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x07,
            'S', 'a', 'v', 'L', 'i', 'n', 'k'
        };
        // Validity: 2020-01-01 to 2049-12-31
        byte[] validity = new byte[]{
            0x30, 0x1e,
            0x17, 0x0d, '2', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
            0x17, 0x0d, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z'
        };
        byte[] spki = kp.getPublic().getEncoded();
        // v3 version [0] EXPLICIT INTEGER 2
        byte[] version = new byte[]{(byte) 0xa0, 0x03, 0x02, 0x01, 0x02};

        ByteArrayOutputStream tbsOut = new ByteArrayOutputStream();
        tbsOut.write(version);
        tbsOut.write(serial);
        tbsOut.write(sigAlg);
        tbsOut.write(name);
        tbsOut.write(validity);
        tbsOut.write(name);
        tbsOut.write(spki);
        byte[] tbs = derSeq(tbsOut.toByteArray());

        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(kp.getPrivate());
        sig.update(tbs);
        byte[] sigBytes = sig.sign();

        ByteArrayOutputStream bitString = new ByteArrayOutputStream();
        bitString.write(0x00);
        bitString.write(sigBytes);
        byte[] sigBitString = derTag(0x03, bitString.toByteArray());

        ByteArrayOutputStream certOut = new ByteArrayOutputStream();
        certOut.write(tbs);
        certOut.write(sigAlg);
        certOut.write(sigBitString);
        byte[] derCert = derSeq(certOut.toByteArray());

        return (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(derCert));
    }

    private static byte[] derSeq(byte[] content) throws Exception {
        return derTag(0x30, content);
    }

    private static byte[] derTag(int tag, byte[] content) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 128) {
            out.write(len);
        } else if (len < 256) {
            out.write(0x81);
            out.write(len);
        } else {
            out.write(0x82);
            out.write((len >> 8) & 0xff);
            out.write(len & 0xff);
        }
        out.write(content);
        return out.toByteArray();
    }

    String trustedKey(String deviceId) {
        return context.getSharedPreferences("savlink_trust", Context.MODE_PRIVATE)
            .getString(deviceId, null);
    }

    void trust(String deviceId, String publicKey, String name) throws Exception {
        String fp =hex(MessageDigest.getInstance("SHA-256").digest(unhex(publicKey)));
        context.getSharedPreferences("savlink_trust", Context.MODE_PRIVATE)
            .edit().putString(deviceId, publicKey)
            .putString(deviceId + "_fp", fp)
            .putString(deviceId + "_name", name)
            .apply();
    }
    }