package kz.keylease.bench;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Measures the Android Keystore operations that KeyLease performs on a
 * device: ECDSA P-256 signing of custody requests (AFU class and
 * user-authentication-bound "presence" class), AES-256-GCM sealing and
 * opening of the 32-byte device factor, the in-keystore HMAC-SHA256 key
 * derivation under a non-exportable device key (AFU and presence class),
 * key generation and key attestation,
 * in the TEE and, where available, in StrongBox. Results go to logcat
 * (tag KLBENCH) and to files/keystore_bench.json.
 */
public class MainActivity extends Activity {
    static final String TAG = "KLBENCH";
    static final int WARM = 5, N = 50, NGEN = 10;
    final StringBuilder json = new StringBuilder();
    TextView view;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        view = new TextView(this);
        view.setTextSize(11);
        ScrollView sv = new ScrollView(this);
        sv.addView(view);
        setContentView(sv);
        final String mode = getIntent().getStringExtra("mode");
        new Thread(() -> {
            if ("enroll".equals(mode)) tbEnroll();
            else if ("open".equals(mode)) tbOpen();
            else runAll();
        }).start();
    }

    void out(String s) {
        Log.i(TAG, s);
        runOnUiThread(() -> view.append(s + "\n"));
    }

    interface Op { void run() throws Exception; }

    static double[] time(Op op, int warm, int n) throws Exception {
        for (int i = 0; i < warm; i++) op.run();
        double[] t = new double[n];
        for (int i = 0; i < n; i++) {
            long s = System.nanoTime();
            op.run();
            t[i] = (System.nanoTime() - s) / 1e6;
        }
        return t;
    }

    static double q(double[] a, double p) {
        double[] s = a.clone();
        Arrays.sort(s);
        double idx = p * (s.length - 1);
        int lo = (int) Math.floor(idx), hi = (int) Math.ceil(idx);
        return s[lo] + (s[hi] - s[lo]) * (idx - lo);
    }

    void record(String name, double[] t) {
        String line = String.format(Locale.US,
                "{\"op\":\"%s\",\"n\":%d,\"median_ms\":%.3f,\"q1_ms\":%.3f,"
                        + "\"q3_ms\":%.3f,\"p5_ms\":%.3f,\"p95_ms\":%.3f}",
                name, t.length, q(t, .5), q(t, .25), q(t, .75), q(t, .05), q(t, .95));
        if (json.length() > 0) json.append(",\n");
        json.append(line);
        out(line);
    }

    void note(String key, String value) {
        if (json.length() > 0) json.append(",\n");
        json.append(String.format("{\"note\":\"%s\",\"value\":\"%s\"}", key,
                value.replace("\"", "'")));
        out(key + " = " + value);
    }

    static String level(KeyInfo ki) {
        if (Build.VERSION.SDK_INT >= 31) {
            switch (ki.getSecurityLevel()) {
                case KeyProperties.SECURITY_LEVEL_STRONGBOX: return "StrongBox";
                case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "TEE";
                case KeyProperties.SECURITY_LEVEL_SOFTWARE: return "software";
                default: return "unknown(" + ki.getSecurityLevel() + ")";
            }
        }
        return ki.isInsideSecureHardware() ? "secure hardware" : "software";
    }

    KeyPair genEc(String alias, boolean strongbox, boolean authBound,
                  byte[] challenge) throws Exception {
        KeyGenParameterSpec.Builder sb = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256);
        if (strongbox) sb.setIsStrongBoxBacked(true);
        if (authBound) {
            sb.setUserAuthenticationRequired(true);
            sb.setUserAuthenticationParameters(300,
                    KeyProperties.AUTH_DEVICE_CREDENTIAL
                            | KeyProperties.AUTH_BIOMETRIC_STRONG);
        }
        if (challenge != null) sb.setAttestationChallenge(challenge);
        KeyPairGenerator g = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        g.initialize(sb.build());
        return g.generateKeyPair();
    }

    SecretKey genAes(String alias, boolean strongbox) throws Exception {
        KeyGenParameterSpec.Builder sb = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256);
        if (strongbox) sb.setIsStrongBoxBacked(true);
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,
                "AndroidKeyStore");
        g.init(sb.build());
        return g.generateKey();
    }

    SecretKey genHmac(String alias, boolean strongbox, boolean authBound,
                      boolean unlockedRequired) throws Exception {
        KeyGenParameterSpec.Builder sb = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_SIGN);
        if (strongbox) sb.setIsStrongBoxBacked(true);
        if (authBound) {
            sb.setUserAuthenticationRequired(true);
            sb.setUserAuthenticationParameters(300,
                    KeyProperties.AUTH_DEVICE_CREDENTIAL
                            | KeyProperties.AUTH_BIOMETRIC_STRONG);
            sb.setInvalidatedByBiometricEnrollment(false);
        }
        if (unlockedRequired) sb.setUnlockedDeviceRequired(true);
        KeyGenerator g = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore");
        g.init(sb.build());
        return g.generateKey();
    }

    /** KEK derivation input: "kek" || D || e || K_cust (32 B). */
    void hmac(String tag, boolean sb, String cls, boolean auth, boolean unl)
            throws Exception {
        final SecretKey key = genHmac("kdf-" + cls + "-" + tag, sb, auth, unl);
        SecretKeyFactory skf = SecretKeyFactory.getInstance(key.getAlgorithm(),
                "AndroidKeyStore");
        note(tag + " HMAC key (" + cls + ") security level",
                level((KeyInfo) skf.getKeySpec(key, KeyInfo.class)));
        final byte[] in = new byte[3 + 16 + 8 + 32];
        new SecureRandom().nextBytes(in);
        try {
            record(tag + " HMAC-SHA256 derive (" + cls + ")", time(() -> {
                Mac m = Mac.getInstance("HmacSHA256");
                m.init(key);
                if (m.doFinal(in).length != 32) throw new IllegalStateException();
            }, WARM, N));
        } catch (UserNotAuthenticatedException e) {
            note(tag + " HMAC (" + cls + ") use", "UserNotAuthenticatedException");
        }
    }

    void backend(String tag, boolean sb) throws Exception {
        final byte[] msg = new byte[200];
        new SecureRandom().nextBytes(msg);
        // key generation
        final int[] k = {0};
        record(tag + " ECDSA P-256 keygen", time(() ->
                genEc("gen-" + tag + "-" + (k[0]++), sb, false, null), 1, NGEN));
        KeyPair kp = genEc("auth-" + tag, sb, false, null);
        KeyFactory kf = KeyFactory.getInstance(kp.getPrivate().getAlgorithm(),
                "AndroidKeyStore");
        note(tag + " EC key security level",
                level(kf.getKeySpec(kp.getPrivate(), KeyInfo.class)));
        final PrivateKey priv = kp.getPrivate();
        final PublicKey pub = kp.getPublic();
        final byte[][] sig = new byte[1][];
        record(tag + " ECDSA P-256 sign (AFU class)", time(() -> {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(priv);
            s.update(msg);
            sig[0] = s.sign();
        }, WARM, N));
        record(tag + " ECDSA P-256 verify (software)", time(() -> {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(pub);
            s.update(msg);
            if (!s.verify(sig[0])) throw new IllegalStateException("verify");
        }, WARM, N));
        // AES-256-GCM sealing of the 32-byte device factor
        record(tag + " AES-256 keygen", time(() ->
                genAes("aesgen-" + tag + "-" + (k[0]++), sb), 1, NGEN));
        final SecretKey aes = genAes("seal-" + tag, sb);
        SecretKeyFactory skf = SecretKeyFactory.getInstance(aes.getAlgorithm(),
                "AndroidKeyStore");
        note(tag + " AES key security level",
                level((KeyInfo) skf.getKeySpec(aes, KeyInfo.class)));
        final byte[] kdev = new byte[32];
        new SecureRandom().nextBytes(kdev);
        final byte[][] ct = new byte[2][];
        record(tag + " AES-256-GCM seal K_dev (32 B)", time(() -> {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, aes);
            ct[0] = c.getIV();
            ct[1] = c.doFinal(kdev);
        }, WARM, N));
        record(tag + " AES-256-GCM open K_dev (32 B)", time(() -> {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, aes, new GCMParameterSpec(128, ct[0]));
            byte[] p = c.doFinal(ct[1]);
            if (!Arrays.equals(p, kdev)) throw new IllegalStateException("open");
        }, WARM, N));
        // in-keystore derivation under the non-exportable device key
        hmac(tag, sb, "AFU class", false, false);
        hmac(tag, sb, "AFU class, unlocked device required", false, true);
        if (getSystemService(KeyguardManager.class).isDeviceSecure())
            hmac(tag, sb, "presence class", true, false);
        // key attestation (A5): generation with a challenge and chain length
        final byte[] chal = new byte[32];
        new SecureRandom().nextBytes(chal);
        record(tag + " ECDSA P-256 keygen with attestation", time(() ->
                genEc("att-" + tag + "-" + (k[0]++), sb, false, chal), 1, NGEN));
        genEc("att-" + tag, sb, false, chal);
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        Certificate[] chain = ks.getCertificateChain("att-" + tag);
        note(tag + " attestation chain length", String.valueOf(chain.length));
        // presence class: user-authentication-bound key (300 s window)
        KeyguardManager km = getSystemService(KeyguardManager.class);
        if (km.isDeviceSecure()) {
            KeyPair pk = genEc("pres-" + tag, sb, true, null);
            final PrivateKey ppriv = pk.getPrivate();
            note(tag + " presence key security level", level(
                    kf.getKeySpec(ppriv, KeyInfo.class)));
            try {
                record(tag + " ECDSA P-256 sign (presence class)", time(() -> {
                    Signature s = Signature.getInstance("SHA256withECDSA");
                    s.initSign(ppriv);
                    s.update(msg);
                    s.sign();
                }, WARM, N));
            } catch (UserNotAuthenticatedException e) {
                note(tag + " presence key use", "UserNotAuthenticatedException "
                        + "(device not unlocked within the 300 s window)");
            }
        } else {
            note(tag + " presence key", "skipped: no secure lock screen");
        }
    }

    void ed25519() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            g.initialize(new KeyGenParameterSpec.Builder("ed",
                    KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("ed25519"))
                    .setDigests(KeyProperties.DIGEST_NONE).build());
            final KeyPair kp = g.generateKeyPair();
            final byte[] msg = new byte[200];
            record("TEE Ed25519 sign", time(() -> {
                Signature s = Signature.getInstance("Ed25519");
                s.initSign(kp.getPrivate());
                s.update(msg);
                s.sign();
            }, WARM, N));
        } catch (Throwable t) {
            note("Ed25519 in AndroidKeyStore", "unsupported: " + t.getClass()
                    .getSimpleName() + ": " + t.getMessage());
        }
    }

    void runAll() {
        try {
            note("device", Build.MANUFACTURER + " " + Build.MODEL + " ("
                    + Build.DEVICE + ")");
            note("android", Build.VERSION.RELEASE + " / API " + Build.VERSION.SDK_INT);
            if (Build.VERSION.SDK_INT >= 31) note("soc", Build.SOC_MANUFACTURER
                    + " " + Build.SOC_MODEL);
            boolean hasSb = getPackageManager().hasSystemFeature(
                    PackageManager.FEATURE_STRONGBOX_KEYSTORE);
            note("strongbox feature", String.valueOf(hasSb));
            note("secure lock screen", String.valueOf(
                    getSystemService(KeyguardManager.class).isDeviceSecure()));
            backend("TEE", false);
            if (hasSb) {
                try {
                    backend("StrongBox", true);
                } catch (Throwable t) {
                    note("StrongBox", "failed: " + t);
                }
            }
            ed25519();
            File f = new File(getFilesDir(), "keystore_bench.json");
            try (FileOutputStream o = new FileOutputStream(f)) {
                o.write(("[\n" + json + "\n]\n").getBytes(StandardCharsets.UTF_8));
            }
            out("DONE " + f.getAbsolutePath());
        } catch (Throwable t) {
            out("ERROR " + Log.getStackTraceString(t));
        }
    }

    // ---------------------------------------------------------------- E12
    // Networked testbed. The Mac pushes files/testbed.json
    //   {"custodians":[{"cid","url","pin"}], "profiles":[{"name","t","cids"}]}
    // "enroll" creates the device keys and, per profile, epoch 1 and its
    // shares (files/bundle.json, delivered to the custodians by the Mac);
    // "open" runs cold opens and writes files/e12_<label>.json.

    static final String TB_AUTH = "tb_auth", TB_PRES = "tb_presence", TB_KDF = "tb_kdf";

    java.security.PrivateKey ksPriv(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return (java.security.PrivateKey) ks.getKey(alias, null);
    }

    PublicKey ksPub(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks.getCertificate(alias).getPublicKey();
    }

    SecretKey ksSecret(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return (SecretKey) ks.getKey(alias, null);
    }

    Proto.Signer ksSigner(String alias) throws Exception {
        final java.security.PrivateKey k = ksPriv(alias);
        return msg -> {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(k);
            s.update(msg);
            return s.sign();
        };
    }

    Proto.Deriver ksDeriver(String alias) throws Exception {
        final SecretKey k = ksSecret(alias);
        return msg -> {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(k);
            return m.doFinal(msg);
        };
    }

    String readFile(String name) throws Exception {
        return new String(java.nio.file.Files.readAllBytes(
                new File(getFilesDir(), name).toPath()), StandardCharsets.UTF_8);
    }

    void writeFile(String name, String data) throws Exception {
        try (FileOutputStream o = new FileOutputStream(new File(getFilesDir(), name))) {
            o.write(data.getBytes(StandardCharsets.UTF_8));
        }
    }

    java.util.Map<Long, Proto.Custodian> tbCustodians(org.json.JSONObject tb) throws Exception {
        java.util.Map<Long, Proto.Custodian> m = new java.util.HashMap<>();
        org.json.JSONArray a = tb.getJSONArray("custodians");
        for (int i = 0; i < a.length(); i++) {
            org.json.JSONObject c = a.getJSONObject(i);
            String pin = c.optString("pin", "");
            m.put(c.getLong("cid"), new Proto.Custodian(c.getLong("cid"),
                    c.getString("url"), pin.isEmpty() || "null".equals(pin) ? null : pin));
        }
        return m;
    }

    void tbEnroll() {
        try {
            org.json.JSONObject tb = new org.json.JSONObject(readFile("testbed.json"));
            java.util.Map<Long, Proto.Custodian> cm = tbCustodians(tb);
            genEc(TB_AUTH, false, false, null);
            genEc(TB_PRES, false, true, null);
            genHmac(TB_KDF, false, false, false);
            KeyInfo ki = (KeyInfo) KeyFactory.getInstance("EC", "AndroidKeyStore")
                    .getKeySpec(ksPriv(TB_AUTH), KeyInfo.class);
            out("tb keys: " + level(ki));
            Proto.Signer pres = ksSigner(TB_PRES);
            Proto.Deriver kdf = ksDeriver(TB_KDF);
            byte[] pkA = ksPub(TB_AUTH).getEncoded(), pkP = ksPub(TB_PRES).getEncoded();
            org.json.JSONArray ps = tb.getJSONArray("profiles");
            org.json.JSONArray saved = new org.json.JSONArray();
            StringBuilder bundles = new StringBuilder("[");
            for (int i = 0; i < ps.length(); i++) {
                org.json.JSONObject pj = ps.getJSONObject(i);
                Testbed.Profile p = new Testbed.Profile();
                p.name = pj.getString("name");
                p.t = pj.getInt("t");
                p.dev = Proto.cat(Proto.s("phone-" + p.name + "-"), Proto.rand(8));
                org.json.JSONArray cids = pj.getJSONArray("cids");
                for (int k = 0; k < cids.length(); k++) p.cs.add(cm.get(cids.getLong(k)));
                bundles.append(i == 0 ? "" : ",\n").append(
                        Testbed.enroll(p, pres, kdf, pkA, pkP));
                saved.put(new org.json.JSONObject().put("name", p.name)
                        .put("dev", Proto.hex(p.dev)).put("t", p.t).put("epoch", p.epoch)
                        .put("kc", Proto.hex(p.kc)).put("cids", cids));
                out("enrolled " + p.name);
            }
            writeFile("bundle.json", bundles.append("]\n").toString());
            writeFile("profiles.json", saved.toString());
            getSharedPreferences("tb", MODE_PRIVATE).edit().putLong("ctr", 0).commit();
            out("DONE enroll");
        } catch (UserNotAuthenticatedException e) {
            out("ERROR unlock the phone and run enroll again (presence key)");
        } catch (Throwable t) {
            out("ERROR " + Log.getStackTraceString(t));
        }
    }

    String transport() {
        try {
            android.net.ConnectivityManager cm = getSystemService(
                    android.net.ConnectivityManager.class);
            android.net.NetworkCapabilities nc = cm.getNetworkCapabilities(cm.getActiveNetwork());
            if (nc == null) return "none";
            if (nc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
            if (nc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular";
            return "other";
        } catch (Throwable t) {
            return "unknown";
        }
    }

    void tbOpen() {
        try {
            String label0 = getIntent().getStringExtra("label");
            int trials = getIntent().getIntExtra("trials", 30);
            int delay = getIntent().getIntExtra("delay", 0);
            for (int k = delay; k > 0; k -= 5) {
                out("starting in " + k + " s");
                Thread.sleep(Math.min(5, k) * 1000L);
            }
            String label = label0 != null ? label0 : transport();
            org.json.JSONObject tb = new org.json.JSONObject(readFile("testbed.json"));
            java.util.Map<Long, Proto.Custodian> cm = tbCustodians(tb);
            org.json.JSONArray saved = new org.json.JSONArray(readFile("profiles.json"));
            List<Testbed.Profile> ps = new ArrayList<>();
            for (int i = 0; i < saved.length(); i++) {
                org.json.JSONObject pj = saved.getJSONObject(i);
                Testbed.Profile p = new Testbed.Profile();
                p.name = pj.getString("name");
                p.dev = Proto.unhex(pj.getString("dev"));
                p.t = pj.getInt("t");
                p.epoch = pj.getLong("epoch");
                p.kc = Proto.unhex(pj.getString("kc"));
                org.json.JSONArray cids = pj.getJSONArray("cids");
                for (int k = 0; k < cids.length(); k++) p.cs.add(cm.get(cids.getLong(k)));
                ps.add(p);
            }
            Proto.Signer auth = ksSigner(TB_AUTH);
            Proto.Deriver kdf = ksDeriver(TB_KDF);
            PublicKey pres = ksPub(TB_PRES);
            android.content.SharedPreferences sp = getSharedPreferences("tb", MODE_PRIVATE);
            java.util.concurrent.atomic.AtomicLong ctr =
                    new java.util.concurrent.atomic.AtomicLong(sp.getLong("ctr", 0));
            java.util.concurrent.ExecutorService pool = Testbed.pool();
            StringBuilder j = new StringBuilder();
            j.append(String.format(Locale.US,
                    "{\"device\":\"%s %s\",\"android\":\"%s\",\"label\":\"%s\","
                            + "\"transport\":\"%s\",\"start\":%d,\"trials\":[\n",
                    Build.MANUFACTURER, Build.MODEL, Build.VERSION.RELEASE, label,
                    transport(), System.currentTimeMillis()));
            int done = 0;
            for (int i = 0; i < trials; i++) {
                for (Testbed.Profile p : ps) {
                    String line = Testbed.open(p, auth, kdf, pres, ctr, pool);
                    sp.edit().putLong("ctr", ctr.get()).commit();
                    j.append(done++ == 0 ? "" : ",\n").append(line);
                    out(i + " " + line.substring(0, Math.min(140, line.length())));
                    Thread.sleep(300);
                }
            }
            pool.shutdownNow();
            j.append(String.format(Locale.US, "\n],\"end\":%d,\"transport_end\":\"%s\"}\n",
                    System.currentTimeMillis(), transport()));
            writeFile("e12_" + label + ".json", j.toString());
            out("DONE open " + label);
        } catch (Throwable t) {
            out("ERROR " + Log.getStackTraceString(t));
        }
    }
}
