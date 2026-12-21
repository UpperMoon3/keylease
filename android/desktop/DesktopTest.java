package kz.keylease.bench;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicLong;

/** Desktop check of Proto/Testbed against lease.server custodians, with
 * software keys in place of the Android Keystore.
 * args: provisionCmd bundlePath t trials cid,url,pin ... */
public class DesktopTest {
    public static void main(String[] a) throws Exception {
        // primitives against the platform / fallbacks
        byte[] m = Proto.rand(200);
        if (!Arrays.equals(Proto.Keccak.sha3_256(m),
                java.security.MessageDigest.getInstance("SHA3-256").digest(m)))
            throw new AssertionError("keccak");
        if (!Arrays.equals(Proto.Keccak.sha3_256(new byte[0]),
                java.security.MessageDigest.getInstance("SHA3-256").digest(new byte[0])))
            throw new AssertionError("keccak empty");
        Proto.Eph e1 = new Proto.Eph();
        byte[] sk = Proto.rand(32), pk = Proto.X25519.scalarMult(sk, Proto.X25519.BASE);
        Proto.Eph e2 = new Proto.Eph(); e2.kp = null; e2.sk = sk; e2.pk = pk;
        if (!Arrays.equals(e1.exchange(pk), e2.exchange(e1.pk)))
            throw new AssertionError("x25519");
        System.out.println("primitives ok");

        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair auth = g.generateKeyPair(), pres = g.generateKeyPair();
        byte[] kdev = Proto.rand(32);
        Proto.Signer sa = msg -> sig(auth, msg), sp = msg -> sig(pres, msg);
        Proto.Deriver kd = msg -> Proto.hmac(kdev, msg);

        Testbed.Profile p = new Testbed.Profile();
        p.name = "desktop"; p.dev = Proto.rand(16); p.t = Integer.parseInt(a[2]);
        for (int i = 4; i < a.length; i++) {
            String[] f = a[i].split(",", 3);
            p.cs.add(new Proto.Custodian(Long.parseLong(f[0]), f[1],
                    f.length > 2 && !f[2].isEmpty() ? f[2] : null));
        }
        String bundle = Testbed.enroll(p, sp, kd, auth.getPublic().getEncoded(),
                pres.getPublic().getEncoded());
        Files.write(Paths.get(a[1]), bundle.getBytes());
        Process pr = new ProcessBuilder("sh", "-c", a[0]).inheritIO().start();
        if (pr.waitFor() != 0) throw new AssertionError("provision failed");
        AtomicLong ctr = new AtomicLong();
        ExecutorService pool = Testbed.pool();
        for (int i = 0; i < Integer.parseInt(a[3]); i++)
            System.out.println(Testbed.open(p, sa, kd, pres.getPublic(), ctr, pool));
        pool.shutdownNow();
    }

    static byte[] sig(KeyPair k, byte[] msg) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k.getPrivate());
        s.update(msg);
        return s.sign();
    }
}
