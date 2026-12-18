# TLA+ model of two-phase rotation and resume

`KeyLeaseRotation.tla` models the persisted device state (next, pending,
committed), custodian slots and commit notices of KeyLease, with crashes at
every step (also during RESUME), RENEW/commit notices at any time, an
asynchronous network that loses, delays, reorders and duplicates messages,
and fail-stop custodians that lose their storage.

Invariants: `CommittedRecoverable` (the committed epoch is held by at least
t live custodians), `NoReuse`, `CommittedWasPending`, `TypeOK`.

Run (Java 11+, tla2tools.jar from https://github.com/tlaplus/tlaplus/releases):

    TLA2TOOLS=/path/to/tla2tools.jar sh run_tlc.sh

The two `mut_*` configurations are deliberately broken variants (resume
adopts a pending epoch with t instead of w holders; custodians keep only the
newest epoch); TLC must report a violation for both. Results of the run
reported in the paper are in `../results/tla_tlc_results.txt`.
