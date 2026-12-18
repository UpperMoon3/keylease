"""E11: one transient exposure of process memory.

With the sealed device factor of the submitted design, a cold open unseals
K_dev into application memory, so a single memory read (RAM acquisition at
seizure, a crash dump, a transient compromise) yields K_dev for good. A
later coalition of t custodians then derives the key-encryption key of any
later epoch without the device key store. With in-key-store derivation
(KEK_e = HKDF(HMAC_{K_dev}(ctx || K_cust,e)), K_dev a non-exportable HMAC
key) memory never holds K_dev, and the same exposure is confined to the
epoch it happened in.

Timeline per run: enrol; store record r1; cold open, adversary copies the
process memory once (and a storage image); daily rotation; store record r2;
seizure; lease lapses; t custodians hand their storage to the adversary,
which has a storage image but no key-store access.
"""
import copy
import json

from common import World, DAY, HOUR, OUT
from lease import shamir
from lease.prims import aead_open, enc, hkdf, dec


def custodian_kcust(w, epoch, t):
    """Shares of `epoch` read from the storage of t custodians."""
    shares = []
    for c in w.custodians[:t]:
        rec, _ = c.dev[w.dev].slots[epoch]
        x, y, *_ = dec(rec)
        shares.append((int.from_bytes(x, "big"), y))
    return shamir.combine(shares)


def try_read(kek, image, dev, epoch, rid):
    try:
        rk = aead_open(kek, image["wraps"][rid], enc(dev, epoch, rid))
        return aead_open(rk, image["records"][rid], rid.encode())
    except Exception:
        return None


def run(kdf):
    w = World("L-bg", kdf=kdf)
    c = w.client
    c.put_record("r1", b"before exposure")
    c.lock()
    w.ks.state = "locked"
    c.unlock()                                    # background cold open
    memory = copy.deepcopy(c.mem)                 # one transient exposure
    image_exp = w.image()                         # storage at that time
    e_exp = c.epoch
    w.clock.advance(DAY)
    w.ks.state = "unlocked"
    c.rotate()                                    # daily rotation
    c.put_record("r2", b"after rotation")
    e_now = c.epoch
    image = w.image()                             # seizure
    w.clock.advance(4 * HOUR)
    out = {"kdf": kdf, "exposed_items": sorted(memory),
           "epoch_at_exposure": e_exp, "epoch_at_seizure": e_now}
    # (a) record present at exposure: readable with the exposed KEK from an
    #     image of that time (inherent to A_mem, both designs)
    out["r1_with_exposed_kek"] = try_read(memory["kek"], image_exp, w.dev,
                                          e_exp, "r1") is not None
    # (b) later record: t custodians give K_cust of the current epoch; the
    #     adversary has no key-store access
    kcust = custodian_kcust(w, e_now, w.t)
    info = b"lease-kek" + enc(w.dev, e_now)
    if "kdev" in memory:
        kek = hkdf(memory["kdev"] + kcust, info)
        out["r2_by_t_custodians"] = try_read(kek, image, w.dev, e_now,
                                             "r2") is not None
    else:
        # the only other route is the key-store HMAC, which needs access
        out["r2_by_t_custodians"] = False
        try:
            w.adversary_client(image, "none").ks.derive(c.kdf_key,
                                                        info + kcust)
            out["keystore_derive_without_access"] = True
        except Exception as e:
            out["keystore_derive_without_access"] = type(e).__name__
    return out


res = [run("sealed"), run("keystore")]
for r in res:
    print(r)
json.dump(res, open(OUT + "/e11_memory.json", "w"), indent=1)
