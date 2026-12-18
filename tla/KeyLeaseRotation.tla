------------------------- MODULE KeyLeaseRotation -------------------------
(***************************************************************************)
(* Two-phase epoch rotation and the resume rule of KeyLease (Algorithm 1), *)
(* at the level of persisted state. The device persists next, pending and *)
(* committed atomically; volatile state (collected receipts) is lost at a  *)
(* crash. Custodians follow lease/custodian.py: a PUT is accepted only for *)
(* an epoch above every epoch seen, keeps the committed slot it names and  *)
(* the new one; a commit notice (piggybacked on RENEW) drops older slots.  *)
(*                                                                         *)
(* Beyond the logical fault injection of E2 the model covers:             *)
(*  - crashes at every step, including repeatedly during RESUME;          *)
(*  - RENEW (commit notices) issued at any time, concurrently with a      *)
(*    rotation;                                                            *)
(*  - an asynchronous network that loses, delays, reorders and duplicates *)
(*    PUT, ACK and notice messages;                                        *)
(*  - fail-stop custodians that lose their storage, up to MaxFail.         *)
(* KeepCommitted and ResumeQuorum let mutants of the design be checked.    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS N, T, W, MaxEpoch, MaxCrash, MaxFail, KeepCommitted, ResumeQuorum

Cust == 1..N

VARIABLES
  committed,   \* device: committed epoch (persistent)
  pending,     \* device: pending epoch, 0 if none (persistent)
  next,        \* device: next unused epoch number (persistent)
  pc,          \* device: control state (volatile)
  acks,        \* device: receipts collected for pending (volatile)
  crashes,     \* number of device crashes so far
  slots,       \* custodian i: set of epochs whose share it stores
  maxE,        \* custodian i: highest epoch accepted in a PUT
  ccom,        \* custodian i: committed epoch it knows of
  failed,      \* custodians that failed and lost their storage
  msgs,        \* messages ever sent (delivery may repeat or never happen)
  used         \* epochs ever placed in pending (history, for invariants)

vars == <<committed, pending, next, pc, acks, crashes, slots, maxE, ccom,
          failed, msgs, used>>

Init ==
  /\ committed = 1 /\ pending = 0 /\ next = 2 /\ pc = "idle"
  /\ acks = {} /\ crashes = 0
  /\ slots = [i \in Cust |-> {1}] /\ maxE = [i \in Cust |-> 1]
  /\ ccom = [i \in Cust |-> 1]
  /\ failed = {} /\ msgs = {} /\ used = {1}

Alive == Cust \ failed

-------------------------------------------------------------------------
(* Device *)

\* persist next <- next + 1 (a crash right after leaves a skipped number)
Prepare ==
  /\ pc = "idle" /\ pending = 0 /\ next <= MaxEpoch
  /\ next' = next + 1 /\ pc' = "prepared"
  /\ UNCHANGED <<committed, pending, acks, crashes, slots, maxE, ccom,
                 failed, msgs, used>>

\* persist pending <- e, then send PUT(e, committed) to every custodian
StartPut ==
  /\ pc = "prepared"
  /\ pending' = next - 1 /\ used' = used \cup {next - 1}
  /\ msgs' = msgs \cup {[type |-> "PUT", e |-> next - 1, c |-> committed,
                         to |-> i] : i \in Cust}
  /\ pc' = "wait" /\ acks' = {}
  /\ UNCHANGED <<committed, next, crashes, slots, maxE, ccom, failed>>

RecvAck ==
  /\ pc = "wait"
  /\ \E m \in msgs : m.type = "ACK" /\ m.e = pending /\ acks' = acks \cup {m.from}
  /\ UNCHANGED <<committed, pending, next, pc, crashes, slots, maxE, ccom,
                 failed, msgs, used>>

\* atomic promotion once W receipts are in
Promote ==
  /\ pc = "wait" /\ Cardinality(acks) >= W
  /\ committed' = pending /\ pending' = 0 /\ pc' = "idle" /\ acks' = {}
  /\ UNCHANGED <<next, crashes, slots, maxE, ccom, failed, msgs, used>>

\* timeout with fewer than W receipts: abandon (epoch is never reused)
Abort ==
  /\ pc = "wait" /\ Cardinality(acks) < W
  /\ pending' = 0 /\ pc' = "idle" /\ acks' = {}
  /\ UNCHANGED <<committed, next, crashes, slots, maxE, ccom, failed, msgs,
                 used>>

\* RENEW carries the committed epoch; it may be issued at any time
Renew ==
  /\ pc \in {"idle", "wait", "prepared"}
  /\ msgs' = msgs \cup {[type |-> "NOTICE", c |-> committed, to |-> i] : i \in Cust}
  /\ UNCHANGED <<committed, pending, next, pc, acks, crashes, slots, maxE,
                 ccom, failed, used>>

\* crash anywhere, also during resume: volatile state is lost
Crash ==
  /\ crashes < MaxCrash
  /\ crashes' = crashes + 1 /\ pc' = "resume" /\ acks' = {}
  /\ UNCHANGED <<committed, pending, next, slots, maxE, ccom, failed, msgs,
                 used>>

\* resume rule: adopt pending only if ResumeQuorum reachable custodians
\* hold it (the design uses W); otherwise abandon it. Reachability is any
\* subset of the live custodians.
Resume ==
  /\ pc = "resume"
  /\ IF pending = 0
     THEN /\ pc' = "idle"
          /\ UNCHANGED <<committed, pending>>
     ELSE \E R \in SUBSET Alive :
            IF Cardinality({i \in R : pending \in slots[i]}) >= ResumeQuorum
            THEN /\ committed' = pending /\ pending' = 0 /\ pc' = "idle"
            ELSE /\ pending' = 0 /\ pc' = "idle"
                 /\ UNCHANGED committed
  /\ UNCHANGED <<next, acks, crashes, slots, maxE, ccom, failed, msgs, used>>

-------------------------------------------------------------------------
(* Custodians *)

RecvPut(i) ==
  /\ i \in Alive
  /\ \E m \in msgs :
       /\ m.type = "PUT" /\ m.to = i /\ m.e > maxE[i]
       /\ slots' = [slots EXCEPT ![i] =
                      (IF KeepCommitted THEN {x \in slots[i] : x = m.c}
                                        ELSE {}) \cup {m.e}]
       /\ maxE' = [maxE EXCEPT ![i] = m.e]
       /\ ccom' = [ccom EXCEPT ![i] = m.c]
       /\ msgs' = msgs \cup {[type |-> "ACK", e |-> m.e, from |-> i]}
  /\ UNCHANGED <<committed, pending, next, pc, acks, crashes, failed, used>>

\* lease/custodian.py _set_committed
RecvNotice(i) ==
  /\ i \in Alive
  /\ \E m \in msgs :
       /\ m.type = "NOTICE" /\ m.to = i
       /\ (m.c \in slots[i] \/ m.c >= ccom[i])
       /\ LET c2 == IF m.c > ccom[i] THEN m.c ELSE ccom[i] IN
            /\ ccom' = [ccom EXCEPT ![i] = c2]
            /\ slots' = [slots EXCEPT ![i] = {x \in slots[i] : x >= c2}]
  /\ UNCHANGED <<committed, pending, next, pc, acks, crashes, maxE, failed,
                 msgs, used>>

Fail(i) ==
  /\ i \in Alive /\ Cardinality(failed) < MaxFail
  /\ failed' = failed \cup {i}
  /\ slots' = [slots EXCEPT ![i] = {}]
  /\ UNCHANGED <<committed, pending, next, pc, acks, crashes, maxE, ccom,
                 msgs, used>>

Next ==
  \/ Prepare \/ StartPut \/ RecvAck \/ Promote \/ Abort \/ Renew \/ Crash
  \/ Resume
  \/ \E i \in Cust : RecvPut(i) \/ RecvNotice(i) \/ Fail(i)

Spec == Init /\ [][Next]_vars

-------------------------------------------------------------------------
(* Properties *)

TypeOK ==
  /\ committed \in 1..MaxEpoch /\ pending \in 0..MaxEpoch
  /\ pc \in {"idle", "prepared", "wait", "resume"}

\* G6: no crash loses committed data: the committed epoch can always be
\* reconstructed from live custodians
CommittedRecoverable ==
  Cardinality({i \in Alive : committed \in slots[i]}) >= T

\* epochs are never reused, and pending is always newer than committed
NoReuse ==
  /\ next > committed
  /\ pending # 0 => (pending > committed /\ pending < next)

\* no mixed epochs: whatever the device holds as committed was once pending
\* (or is the enrolment epoch) and was acknowledged durably
CommittedWasPending == committed \in used

=============================================================================
