#!/bin/sh
# Model-check KeyLeaseRotation for the configurations of E2 and two mutants.
# Usage: TLA2TOOLS=/path/to/tla2tools.jar sh run_tlc.sh
cd "$(dirname "$0")"
run() {
  name=$1; shift
  cat > "$name.cfg" <<CFG
SPECIFICATION Spec
CONSTANTS $*
INVARIANTS TypeOK CommittedRecoverable NoReuse CommittedWasPending
CFG
  echo "== $name: $*"
  java -XX:+UseParallelGC -cp "$TLA2TOOLS" tlc2.TLC -workers auto -deadlock \
       -config "$name.cfg" KeyLeaseRotation.tla 2>&1 |
    grep --line-buffered -E "states generated|No error|violated|Error:|depth|finished in" 
}
run c232  N=3 T=2 W=2 MaxEpoch=4 MaxCrash=3 MaxFail=0 KeepCommitted=TRUE ResumeQuorum=2
run c233  N=3 T=2 W=3 MaxEpoch=4 MaxCrash=3 MaxFail=1 KeepCommitted=TRUE ResumeQuorum=3
run c423  N=4 T=2 W=3 MaxEpoch=4 MaxCrash=3 MaxFail=1 KeepCommitted=TRUE ResumeQuorum=3
# mutants: the checker must find these
run mut_resume_t  N=4 T=2 W=3 MaxEpoch=4 MaxCrash=3 MaxFail=1 KeepCommitted=TRUE ResumeQuorum=2
run mut_drop_comm N=3 T=2 W=2 MaxEpoch=4 MaxCrash=2 MaxFail=0 KeepCommitted=FALSE ResumeQuorum=2
run c534  N=5 T=3 W=4 MaxEpoch=3 MaxCrash=2 MaxFail=1 KeepCommitted=TRUE ResumeQuorum=4
run c535  N=5 T=3 W=5 MaxEpoch=3 MaxCrash=1 MaxFail=2 KeepCommitted=TRUE ResumeQuorum=5
