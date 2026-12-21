#!/bin/sh
# E12 phone driver: push the testbed description, enroll, provision the
# custodians, run cold opens, and pull the results.
#   sh e12_phone.sh enroll TESTBED.json PHONE_TESTBED.json
#   sh e12_phone.sh open LABEL TRIALS
set -e
cd "$(dirname "$0")"
PKG=kz.keylease.bench
PY=${PY:-python3}
wait_for() {   # wait until the app logs DONE/ERROR
  adb logcat -c
  adb shell am start -S -n $PKG/.MainActivity "$@" >/dev/null
  while :; do
    l=$(adb logcat -d -s KLBENCH:I | grep -E "DONE|ERROR" | tail -1)
    [ -n "$l" ] && { echo "$l"; case "$l" in *ERROR*) exit 1;; esac; break; }
    sleep 2
  done
}
case "$1" in
enroll)
  adb shell "run-as $PKG mkdir -p files"; adb shell "run-as $PKG sh -c 'cat > files/testbed.json'" < "$3"
  wait_for --es mode enroll
  adb exec-out run-as $PKG cat files/bundle.json > "${TMPDIR:-/tmp}/e12_bundle.json"
  $PY e12_provision.py "${TMPDIR:-/tmp}/e12_bundle.json" "$2" ;;
open)
  wait_for --es mode open --es label "$2" --ei trials "${3:-30}"
  adb exec-out run-as $PKG cat "files/e12_$2.json" > "../results/e12_phone_$2.json"
  echo "saved ../results/e12_phone_$2.json" ;;
esac
