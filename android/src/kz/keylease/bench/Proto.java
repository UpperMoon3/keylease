package kz.keylease.bench;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Device side of the KeyLease GET path, wire-compatible with the Python
 * prototype (lease/prims.py, lease/shamir.py, lease/client.py) and with
 * lease/server.py. Plain Java (no Android classes), so that the same code
 * is tested on a desktop JDK against the Python custodians.
 *
 * Reply confinement uses the classical variant of the prototype's hybrid
 * KEM (hashed X25519); the ML-KEM-768 half is not available in the Android
 * platform API and is accounted for separately (E4).
 */
public final class Proto {
    private Proto() {}

    static final SecureRandom RNG = new SecureRandom();
    static final byte[] CHECK = "lease-key-check".getBytes(StandardCharsets.US_ASCII);

    // ------------------------------------------------------------ encoding
    static byte[] u64(long v) {
        return ByteBuffer.allocate(8).putLong(v).array();
    }

    static byte[] s(String x) {
        return x.getBytes(StandardCharsets.UTF_8);
    }

    /** enc(): 4-byte big-endian length prefix per field; longs as 8 bytes. */
    static byte[] enc(Object... fields) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (Object f : fields) {
            byte[] b = f instanceof byte[] ? (byte[]) f
                    : f instanceof String ? s((String) f)
                    : u64(((Number) f).longValue());
            o.write(ByteBuffer.allocate(4).putInt(b.length).array(), 0, 4);
            o.write(b, 0, b.length);
        }
        return o.toByteArray();
    }

    static List<byte[]> dec(byte[] buf) {
        List<byte[]> out = new ArrayList<>();
        int i = 0;
        while (i < buf.length) {
            if (i + 4 > buf.length) throw new IllegalArgumentException("truncated");
            int L = ByteBuffer.wrap(buf, i, 4).getInt();
            if (L < 0 || i + 4 + L > buf.length) throw new IllegalArgumentException("truncated");
            out.add(Arrays.copyOfRange(buf, i + 4, i + 4 + L));
            i += 4 + L;
        }
        return out;
    }

    static long num(byte[] b) {
        return new BigInteger(1, b).longValue();
    }

    static byte[] cat(byte[]... parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.write(p, 0, p.length);
        return o.toByteArray();
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    static byte[] unhex(String h) {
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++)
            b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    static byte[] rand(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    // ------------------------------------------------------------ hashes
    /** Framed SHA-256 of prims.sha256(): each part length-prefixed. */
    static byte[] sha256(byte[]... parts) throws Exception {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts) {
            d.update(ByteBuffer.allocate(4).putInt(p.length).array());
            d.update(p);
        }
        return d.digest();
    }

    static byte[] hmac(byte[] key, byte[]... parts) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }

    /** HKDF-SHA256, salt = none (32 zero bytes), 32-byte output. */
    static byte[] hkdf(byte[] ikm, byte[] info) throws Exception {
        byte[] prk = hmac(new byte[32], ikm);
        return hmac(prk, info, new byte[]{1});
    }

    static String sha3Impl = null;

    static byte[] sha3(byte[] m) throws Exception {
        try {
            byte[] r = MessageDigest.getInstance("SHA3-256").digest(m);
            sha3Impl = "platform";
            return r;
        } catch (java.security.NoSuchAlgorithmException e) {
            sha3Impl = "java";
            return Keccak.sha3_256(m);
        }
    }

    // ------------------------------------------------------------ AEAD
    static byte[] aeadSeal(byte[] key, byte[] pt, byte[] ad) throws Exception {
        byte[] nonce = rand(12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, nonce));
        c.updateAAD(ad);
        return cat(nonce, c.doFinal(pt));
    }

    static byte[] aeadOpen(byte[] key, byte[] ct, byte[] ad) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, ct, 0, 12));
        c.updateAAD(ad);
        return c.doFinal(ct, 12, ct.length - 12);
    }

    // ------------------------------------------------------------ Shamir GF(2^8)
    static final int[] EXP = new int[512], LOG = new int[256];
    static {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            EXP[i] = x;
            LOG[x] = i;
            int x2 = x << 1;
            if ((x2 & 0x100) != 0) x2 ^= 0x11B;
            x = x2 ^ x;
        }
        for (int i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
    }

    static int gmul(int a, int b) {
        return (a == 0 || b == 0) ? 0 : EXP[LOG[a] + LOG[b]];
    }

    static int gdiv(int a, int b) {
        return a == 0 ? 0 : EXP[(LOG[a] - LOG[b] + 255) % 255];
    }

    /** Returns n shares; share i (1-based) has abscissa i. */
    static byte[][] split(byte[] secret, int t, int n) {
        int L = secret.length;
        byte[][] co = new byte[t][];
        co[0] = secret;
        for (int j = 1; j < t; j++) co[j] = rand(L);
        byte[][] sh = new byte[n][L];
        for (int x = 1; x <= n; x++)
            for (int b = 0; b < L; b++) {
                int acc = 0;
                for (int j = t - 1; j >= 0; j--) acc = gmul(acc, x) ^ (co[j][b] & 0xff);
                sh[x - 1][b] = (byte) acc;
            }
        return sh;
    }

    static byte[] combine(int[] xs, byte[][] ys) {
        int L = ys[0].length;
        byte[] out = new byte[L];
        for (int i = 0; i < xs.length; i++) {
            int num = 1, den = 1;
            for (int j = 0; j < xs.length; j++)
                if (i != j) {
                    num = gmul(num, xs[j]);
                    den = gmul(den, xs[i] ^ xs[j]);
                }
            int lam = gdiv(num, den);
            for (int b = 0; b < L; b++) out[b] ^= (byte) gmul(ys[i][b] & 0xff, lam);
        }
        return out;
    }

    // ------------------------------------------------------------ X25519
    static final byte[] X25519_SPKI = unhex("302a300506032b656e032100");
    static String x25519Impl = null;

    /** Ephemeral reply key: holds either a platform key pair or raw scalar. */
    static final class Eph {
        KeyPair kp;
        byte[] sk;
        byte[] pk;

        Eph() throws Exception {
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
                g.initialize(new java.security.spec.NamedParameterSpec("X25519"));
                kp = g.generateKeyPair();
                byte[] e = kp.getPublic().getEncoded();
                pk = Arrays.copyOfRange(e, e.length - 32, e.length);
                x25519Impl = "platform";
            } catch (Exception ex) {
                sk = rand(32);
                pk = X25519.scalarMult(sk, X25519.BASE);
                x25519Impl = "java";
            }
        }

        byte[] exchange(byte[] peer) throws Exception {
            if (kp != null) {
                PublicKey p = KeyFactory.getInstance("XDH").generatePublic(
                        new X509EncodedKeySpec(cat(X25519_SPKI, peer)));
                KeyAgreement ka = KeyAgreement.getInstance("XDH");
                ka.init(kp.getPrivate());
                ka.doPhase(p, true);
                return ka.generateSecret();
            }
            return X25519.scalarMult(sk, peer);
        }

        /** enc(x_pk, b"") : the classical-only public of prims.HybridKEM */
        byte[] pub() {
            return enc(pk, new byte[0]);
        }

        /** prims.HybridKEM.decaps for the classical variant. */
        byte[] decaps(byte[] ct, byte[] label) throws Exception {
            List<byte[]> f = dec(ct);
            byte[] ePk = f.get(0);
            if (f.get(1).length != 0) throw new IllegalArgumentException("pq ciphertext");
            byte[] ss = sha3(cat(exchange(ePk), ePk, pk));
            return hkdf(ss, cat(label, sha256(ct, pub())));
        }
    }

    // ------------------------------------------------------------ transport
    interface Signer { byte[] sign(byte[] msg) throws Exception; }

    interface Deriver { byte[] derive(byte[] msg) throws Exception; }

    static final class Custodian {
        long cid;
        String url, pin;
        Custodian(long cid, String url, String pin) {
            this.cid = cid; this.url = url; this.pin = pin;
        }
    }

    /** One HTTPS POST /rpc on a fresh connection (fresh TLS context, so no
     * session resumption: the cost of a cold start). Returns
     * {connect_ms, total_ms, proc_us} and the body in out[0]. */
    static double[] post(Custodian c, byte[] req, byte[][] out, int timeoutMs)
            throws Exception {
        long t0 = System.nanoTime();
        HttpsURLConnection h = (HttpsURLConnection) new URL(c.url + "/rpc").openConnection();
        SSLContext ctx = SSLContext.getInstance("TLS");
        if (c.pin != null) {
            final String pin = c.pin;
            ctx.init(null, new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] ch, String a) {}
                public void checkServerTrusted(X509Certificate[] ch, String a)
                        throws java.security.cert.CertificateException {
                    try {
                        byte[] d = MessageDigest.getInstance("SHA-256").digest(ch[0].getEncoded());
                        if (!hex(d).equals(pin))
                            throw new java.security.cert.CertificateException("pin mismatch");
                    } catch (java.security.NoSuchAlgorithmException e) {
                        throw new java.security.cert.CertificateException(e);
                    }
                }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }}, null);
            h.setHostnameVerifier((host, sess) -> true);   // identity = pin
        } else {
            ctx.init(null, null, null);
        }
        h.setSSLSocketFactory(ctx.getSocketFactory());
        h.setConnectTimeout(timeoutMs);
        h.setReadTimeout(timeoutMs);
        h.setRequestMethod("POST");
        h.setDoOutput(true);
        h.setRequestProperty("Content-Type", "application/octet-stream");
        h.setRequestProperty("Connection", "close");
        h.setFixedLengthStreamingMode(req.length);
        h.connect();
        long t1 = System.nanoTime();
        try (OutputStream os = h.getOutputStream()) { os.write(req); }
        int code = h.getResponseCode();
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (InputStream is = code == 200 ? h.getInputStream() : h.getErrorStream()) {
            byte[] b = new byte[4096];
            int k;
            while (is != null && (k = is.read(b)) > 0) bo.write(b, 0, k);
        }
        long t2 = System.nanoTime();
        String pu = h.getHeaderField("X-Proc-Us");
        h.disconnect();
        if (code != 200) throw new java.io.IOException("HTTP " + code);
        out[0] = bo.toByteArray();
        return new double[]{(t1 - t0) / 1e6, (t2 - t0) / 1e6,
                pu == null ? -1 : Double.parseDouble(pu)};
    }

    /** Builds the signed GET request of client.py (_req). */
    static byte[] getRequest(long cid, byte[] dev, long ctr, long epoch, byte[] ephPub,
                             Signer signer) throws Exception {
        byte[] body = enc("GET", cid, dev, ctr, epoch, ephPub);
        return enc(body, signer.sign(body));
    }

    /** Opens a GET reply; returns {x, y} of a share whose device signature
     * verifies, or null. */
    static byte[][] openReply(byte[] resp, Eph eph, long cid, byte[] dev, long epoch,
                              PublicKey presence) throws Exception {
        List<byte[]> r = dec(resp);
        if (r.size() < 3 || !"OK".equals(new String(r.get(0), StandardCharsets.UTF_8)))
            return null;
        byte[] key = eph.decaps(r.get(1), s("lease-get"));
        List<byte[]> inner = dec(aeadOpen(key, r.get(2), enc("GET", cid, dev, epoch)));
        byte[] rec = inner.get(0), rsig = inner.get(1);
        List<byte[]> f = dec(rec);
        if (num(f.get(2)) != epoch || !Arrays.equals(f.get(3), dev) || num(f.get(4)) != cid)
            return null;
        Signature v = Signature.getInstance("SHA256withECDSA");
        v.initVerify(presence);
        v.update(cat(s("share"), rec));
        if (!v.verify(rsig)) return null;
        return new byte[][]{f.get(0), f.get(1)};
    }

    static byte[] info(byte[] dev, long epoch) {
        return cat(s("lease-kek"), enc(dev, epoch));
    }

    /** KEK_e = HKDF(HMAC_{K_dev}(info || K_cust), info), HMAC in the key store. */
    static byte[] kek(Deriver kdev, byte[] kcust, byte[] dev, long epoch) throws Exception {
        byte[] inf = info(dev, epoch);
        return hkdf(kdev.derive(cat(inf, kcust)), inf);
    }

    static boolean kcOk(byte[] kek, byte[] kc, byte[] dev, long epoch) {
        try {
            return Arrays.equals(aeadOpen(kek, kc, enc(dev, epoch)), CHECK);
        } catch (Exception e) {
            return false;
        }
    }

    // ------------------------------------------------------------ fallbacks
    /** RFC 7748 X25519 (used only if the platform lacks XDH). */
    static final class X25519 {
        static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
        static final BigInteger A24 = BigInteger.valueOf(121665);
        static final byte[] BASE = new byte[32];
        static { BASE[0] = 9; }

        static BigInteger le(byte[] b) {
            byte[] r = new byte[b.length];
            for (int i = 0; i < b.length; i++) r[i] = b[b.length - 1 - i];
            return new BigInteger(1, r);
        }

        static byte[] toLe(BigInteger v) {
            byte[] be = v.toByteArray(), out = new byte[32];
            for (int i = 0; i < 32 && i < be.length; i++) out[i] = be[be.length - 1 - i];
            return out;
        }

        static byte[] scalarMult(byte[] k, byte[] u) {
            byte[] kc = k.clone();
            kc[0] &= (byte) 248; kc[31] &= 127; kc[31] |= 64;
            BigInteger K = le(kc);
            byte[] uc = u.clone();
            uc[31] &= 127;
            BigInteger x1 = le(uc).mod(P), x2 = BigInteger.ONE, z2 = BigInteger.ZERO,
                    x3 = x1, z3 = BigInteger.ONE;
            int swap = 0;
            for (int t = 254; t >= 0; t--) {
                int kt = K.testBit(t) ? 1 : 0;
                swap ^= kt;
                if (swap == 1) { BigInteger a = x2; x2 = x3; x3 = a; a = z2; z2 = z3; z3 = a; }
                swap = kt;
                BigInteger A = x2.add(z2), AA = A.multiply(A).mod(P),
                        B = x2.subtract(z2), BB = B.multiply(B).mod(P),
                        E = AA.subtract(BB), C = x3.add(z3), D = x3.subtract(z3),
                        DA = D.multiply(A).mod(P), CB = C.multiply(B).mod(P);
                x3 = DA.add(CB).pow(2).mod(P);
                z3 = x1.multiply(DA.subtract(CB).pow(2)).mod(P);
                x2 = AA.multiply(BB).mod(P);
                z2 = E.multiply(AA.add(A24.multiply(E))).mod(P);
            }
            if (swap == 1) { x2 = x3; z2 = z3; }
            return toLe(x2.multiply(z2.modPow(P.subtract(BigInteger.valueOf(2)), P)).mod(P));
        }
    }

    /** FIPS 202 SHA3-256 (used only if the platform lacks it). */
    static final class Keccak {
        static final long[] RC = {
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
            0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
            0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
            0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L};
        static final int[] ROT = {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41,
            45, 15, 21, 8, 18, 2, 61, 56, 14};

        static void f(long[] a) {
            long[] c = new long[5], b = new long[25];
            for (int r = 0; r < 24; r++) {
                for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
                for (int x = 0; x < 5; x++) {
                    long d = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
                    for (int y = 0; y < 25; y += 5) a[y + x] ^= d;
                }
                for (int x = 0; x < 5; x++)
                    for (int y = 0; y < 5; y++)
                        b[y + 5 * ((2 * x + 3 * y) % 5)] = Long.rotateLeft(a[x + 5 * y], ROT[x + 5 * y]);
                for (int x = 0; x < 5; x++)
                    for (int y = 0; y < 25; y += 5)
                        a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
                a[0] ^= RC[r];
            }
        }

        static byte[] sha3_256(byte[] m) {
            int rate = 136;
            long[] a = new long[25];
            byte[] p = Arrays.copyOf(m, (m.length / rate + 1) * rate);
            p[m.length] ^= 0x06;
            p[p.length - 1] ^= (byte) 0x80;
            for (int off = 0; off < p.length; off += rate) {
                for (int i = 0; i < rate / 8; i++) {
                    long v = 0;
                    for (int j = 7; j >= 0; j--) v = (v << 8) | (p[off + 8 * i + j] & 0xffL);
                    a[i] ^= v;
                }
                f(a);
            }
            byte[] out = new byte[32];
            for (int i = 0; i < 32; i++) out[i] = (byte) (a[i / 8] >>> (8 * (i % 8)));
            return out;
        }
    }
}
