#!/bin/bash
# Panic exit status and denied-clock diagnostics (hark stage2, 2026-12-16).
# usage: tests/panic_exit_status.sh <sa-binary>
# 1. Native (llvmc) panics exited with code + 128 truncated to 8 bits, so
#    every code that is 128 mod 256 exited 0; the interpreter exits
#    128 + (code & 0x7f). The native exit code must equal the interpreter's
#    and never be 0.
# 2. `sa test` read a panic that exited 0 as a pass (panic(9600) in
#    sa_plugin_sla test_unit_async_thread_pool hid a future that never
#    turned Ready). A panicking test must be reported as failed.
# 3. With no policy, clock reads return 0 silently and a time-driven wait
#    spins forever. The runtime must say so on stderr, once per process.
set -u
SA=${1:?usage: $0 <sa-binary>}
D=$(cd "$(dirname "$0")/panic_exit_status" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cd "$W"; cp "$D"/*.sa .
unset SA_POLICY_ALLOW_ALL SA_POLICY_JSON SA_POLICY_FILE SA_POLICY_REQUIRED SA_POLICY_TOKENS_JSON
fail=0
for f in p9600 p9601; do
  "$SA" run $f.sa >run-$f.log 2>&1; ri=$?
  if ! "$SA" build-exe $f.sa -o $f.bin >build-$f.log 2>&1; then echo "FAIL $f: build-exe failed"; grep -m1 -i error build-$f.log; fail=1; continue; fi
  ./$f.bin 2>/dev/null; rn=$?
  if [ $rn -eq 0 ] || [ $ri -ne $rn ]; then echo "FAIL $f: interpreter rc=$ri native rc=$rn"; fail=1; else echo "PASS $f: interpreter rc=$ri == native rc=$rn (nonzero)"; fi
done
"$SA" test alias_test.sa >alias.log 2>&1; rc=$?
if [ $rc -eq 0 ] || ! grep -q "test result: FAILED" alias.log; then echo "FAIL alias: sa test rc=$rc"; grep -E "PASS|FAIL|result" alias.log; fail=1; else echo "PASS alias: panic(9600) reported as failure (rc=$rc)"; fi
"$SA" test time_denied_test.sa >time.log 2>&1
n=$(grep -c "\[sa-policy\] time denied" time.log)
if [ "$n" -ne 1 ]; then echo "FAIL time: denied-clock diagnostic seen $n times (want 1)"; fail=1; else echo "PASS time: denied-clock diagnostic printed once"; fi
exit $fail
