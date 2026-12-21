package kz.keylease.bench;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Enrollment and cold open of KeyLease against networked custodians
 * (experiment E12). Plain Java; key-store operations come in through
 * Proto.Signer / Proto.Deriver.
 */
public final class Testbed {
    private Testbed() {}

    static final int TIMEOUT_MS = 15000;

    static final class Profile {
        String name;
        byte[] dev;
        int t;
        long epoch;
        byte[] kc;
        List<Proto.Custodian> cs = new ArrayList<>();
    }

    /** Creates K_cust for epoch 1, splits it (t, n), signs each share record
     * with the presence key and computes the key-check value. Returns the
     * JSON of the enrollment bundle; the shares go to the custodians. */
    static String enroll(Profile p, Proto.Signer presence, Proto.Deriver kdf,
                         byte[] pkAuth, byte[] pkPresence) throws Exception {
        p.epoch = 1;
        byte[] kcust = Proto.rand(32);
        byte[][] sh = Proto.split(kcust, p.t, p.cs.size());
        byte[] kek = Proto.kek(kdf, kcust, p.dev, p.epoch);
        p.kc = Proto.aeadSeal(kek, Proto.CHECK, Proto.enc(p.dev, p.epoch));
        StringBuilder j = new StringBuilder();
        j.append(String.format(Locale.US,
                "{\"name\":\"%s\",\"dev\":\"%s\",\"t\":%d,\"epoch\":%d,\"kc\":\"%s\","
                        + "\"pk_auth\":\"%s\",\"pk_presence\":\"%s\",\"shares\":[",
                p.name, Proto.hex(p.dev), p.t, p.epoch, Proto.hex(p.kc),
                Proto.hex(pkAuth), Proto.hex(pkPresence)));
        for (int i = 0; i < p.cs.size(); i++) {
            long cid = p.cs.get(i).cid;
            byte[] rec = Proto.enc((long) (i + 1), sh[i], p.epoch, p.dev, cid);
            byte[] rsig = presence.sign(Proto.cat(Proto.s("share"), rec));
            j.append(String.format(Locale.US, "%s{\"cid\":%d,\"rec\":\"%s\",\"rsig\":\"%s\"}",
                    i == 0 ? "" : ",", cid, Proto.hex(rec), Proto.hex(rsig)));
        }
        Arrays0.fill(kcust);
        return j.append("]}").toString();
    }

    /** One cold open: fetch shares from all n custodians in parallel over
     * fresh TLS connections, stop at the first t valid ones, reconstruct
     * K_cust, derive KEK_e in the key store and check it. Returns a JSON
     * object with the timings (ms from the start of the open). */
    static String open(Profile p, Proto.Signer auth, Proto.Deriver kdf, PublicKey presence,
                       AtomicLong ctr, ExecutorService pool) throws Exception {
        final long t0 = System.nanoTime();
        final Proto.Eph eph = new Proto.Eph();
        final byte[] ephPub = eph.pub();
        final double ephMs = (System.nanoTime() - t0) / 1e6;
        CompletionService<Object[]> cs = new ExecutorCompletionService<>(pool);
        int n = p.cs.size();
        List<Future<Object[]>> fs = new ArrayList<>();
        for (final Proto.Custodian c : p.cs) {
            fs.add(cs.submit(() -> {
                Object[] r = new Object[6];        // cid, sign, connect, rtt, proc, share|err
                r[0] = c.cid;
                try {
                    long s0 = System.nanoTime();
                    byte[] req = Proto.getRequest(c.cid, p.dev, ctr.incrementAndGet(),
                            p.epoch, ephPub, auth);
                    r[1] = (System.nanoTime() - s0) / 1e6;
                    byte[][] body = new byte[1][];
                    double[] tm = Proto.post(c, req, body, TIMEOUT_MS);
                    r[2] = tm[0];
                    r[3] = tm[1];
                    r[4] = tm[2];
                    byte[][] share = Proto.openReply(body[0], eph, c.cid, p.dev, p.epoch, presence);
                    r[5] = share != null ? share : "invalid share";
                } catch (Exception e) {
                    r[5] = e.getClass().getSimpleName() + ": " + e.getMessage();
                }
                return r;
            }));
        }
        List<Object[]> got = new ArrayList<>();
        List<byte[][]> shares = new ArrayList<>();
        double tShares = -1, tDone = -1, postMs = -1;
        String err = null;
        for (int k = 0; k < n; k++) {
            Future<Object[]> f = cs.poll(TIMEOUT_MS + 2000, TimeUnit.MILLISECONDS);
            if (f == null) break;
            Object[] r = f.get();
            r = java.util.Arrays.copyOf(r, 7);
            r[6] = (System.nanoTime() - t0) / 1e6;   // arrival time
            got.add(r);
            if (r[5] instanceof byte[][]) shares.add((byte[][]) r[5]);
            if (tDone < 0 && shares.size() >= p.t) {
                tShares = (System.nanoTime() - t0) / 1e6;
                long q0 = System.nanoTime();
                int[] xs = new int[p.t];
                byte[][] ys = new byte[p.t][];
                for (int i = 0; i < p.t; i++) {
                    xs[i] = (int) Proto.num(shares.get(i)[0]);
                    ys[i] = shares.get(i)[1];
                }
                byte[] kek = Proto.kek(kdf, Proto.combine(xs, ys), p.dev, p.epoch);
                if (Proto.kcOk(kek, p.kc, p.dev, p.epoch)) {
                    tDone = (System.nanoTime() - t0) / 1e6;
                    postMs = (System.nanoTime() - q0) / 1e6;
                } else {
                    err = "key check failed";
                }
            }
        }
        if (tDone < 0 && err == null) err = "only " + shares.size() + " of t=" + p.t + " shares";
        StringBuilder j = new StringBuilder(String.format(Locale.US,
                "{\"profile\":\"%s\",\"t\":%d,\"n\":%d,\"ok\":%b,\"open_ms\":%.2f,"
                        + "\"shares_ms\":%.2f,\"post_ms\":%.3f,\"eph_ms\":%.3f,\"x25519\":\"%s\","
                        + "\"sha3\":\"%s\",\"err\":%s,\"per\":[",
                p.name, p.t, n, tDone >= 0, tDone, tShares, postMs, ephMs,
                Proto.x25519Impl, Proto.sha3Impl,
                err == null ? "null" : "\"" + err.replace("\"", "'") + "\""));
        for (int i = 0; i < got.size(); i++) {
            Object[] r = got.get(i);
            boolean ok = r[5] instanceof byte[][];
            j.append(String.format(Locale.US,
                    "%s{\"cid\":%d,\"ok\":%b,\"sign_ms\":%s,\"connect_ms\":%s,\"rtt_ms\":%s,"
                            + "\"proc_us\":%s,\"arrive_ms\":%.2f%s}",
                    i == 0 ? "" : ",", (Long) r[0], ok, fmt(r[1]), fmt(r[2]), fmt(r[3]),
                    fmt(r[4]), (Double) r[6],
                    ok ? "" : ",\"err\":\"" + String.valueOf(r[5]).replace("\"", "'") + "\""));
        }
        return j.append("]}").toString();
    }

    static String fmt(Object o) {
        return o == null ? "null" : String.format(Locale.US, "%.3f", (Double) o);
    }

    static ExecutorService pool() {
        return Executors.newCachedThreadPool();
    }

    static final class Arrays0 {
        static void fill(byte[] b) { java.util.Arrays.fill(b, (byte) 0); }
    }
}
