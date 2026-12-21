# KeyLease — prototype, experiments and raw results

Reproducibility package for "KeyLease: Threshold-Leased Key Custody for
Time-Bounded At-Rest Protection of Seized Endpoints in Managed Device Fleets".

    lease/        Shamir over GF(2^8), simulated keystore (AFU / presence
                  access classes), custodian, client (two-phase rotation,
                  resume rule), baselines B0-B2, hybrid X25519+ML-KEM-768
                  KEM, compact Double Ratchet
    experiments/  e1  seizure scenarios S1-S12 against B0-B4 and KeyLease
                  e2  crash injection: every crash point x every reachable set
                  e3  Byzantine custodians, malformed replies, replay,
                      delayed delivery, forged receipts, autonomous erasure,
                      upload forward secrecy, HNDL attack on expiry
                  e4  CPU time (median, IQR, p5/p95) and wire bytes
                  e5  RTT collection (TCP handshake, 11 endpoints)
                  e6  placements, availability, lockout, traffic models
                  e7  composition with the Double Ratchet
                  e8  cumulative-exposure bound on the KeyLease schedule,
                      validated by enumeration and Monte Carlo
                  e10 effective threshold and exposure under overlapping legal
                      reach (CLOUD Act, EU production orders, blocs); rate
                      sweep, breach dwell time, rotation period
                  e11 transient memory disclosure: sealed vs in-keystore
                      device-key derivation
                  e12 networked testbed: e12_provision.py (deliver a device's
                      signed share records), e12_phone.sh (drive the phone over
                      adb: enroll, cold opens on Wi-Fi / cellular),
                      e12_rotate.py (full protocol from a laptop),
                      e12_report.py (summary)
                  make_tables.py / make_figs.py -> ../paper/{tables,figs}
    lease/server.py, lease/remote.py
                  E12: the custodian as an HTTPS service (pinned self-signed
                  certificate, admin port on localhost) and its client side
    deploy/       install_custodian.sh: systemd service on Ubuntu
    android/      E9: Android Keystore benchmark app (Java, built with the SDK
                  command-line tools by build.sh; prebuilt keylease-bench.apk).
                  Install, run, then read files/keystore_bench.json with
                  `adb shell run-as kz.keylease.bench cat files/keystore_bench.json`
                  E12: Proto.java / Testbed.java implement the GET path of the
                  client (wire-compatible with lease/); modes "enroll" and
                  "open" (see experiments/e12_phone.sh); desktop/DesktopTest
                  runs the same code on a JDK against local custodians
    results/      raw JSON results and the logs of the reported runs
                  (e9_keystore_run1/2.json: POCO X8 Pro, Android 16, MT6899;
                  e12_phone_wifi/cellular.json: cold opens, same phone)
    tla/          TLA+ model of rotation/resume and TLC configurations
                  (run_tlc.sh; results in results/tla_tlc_results.txt)
    tests/        cross-checks (ML-KEM interop with kyber-py, Shamir)
    SHA256SUMS    hashes of every file in this package

Requirements: Python >= 3.10 and the packages in requirements.txt:
cryptography >= 47 (native ML-KEM and ML-DSA), numpy, matplotlib, and
kyber-py / dilithium-py (pure-Python cross-checks, imported by tests/ and e4).
Tested environment: Python 3.10.12, cryptography 51.0.1 (OpenSSL backend),
numpy 2.2.6, matplotlib 3.10.9, kyber-py 1.2.0, dilithium-py 1.5.1.

    pip install -r requirements.txt
    ./run_all.sh     # e2 takes ~40 min; e5 measures live RTTs (~7 min) and is
                     # skipped if results/e5_rtt_samples.json exists

Reported numbers were produced on an Apple M1 (macOS, Python 3.10.12,
cryptography 51.0.1, OpenSSL backend). Custodians run in-process and the
keystore is simulated; see the paper for the scope of each experiment.
