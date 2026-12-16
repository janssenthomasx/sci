#!/bin/bash
# Module constant as a load address on the llvmc route (hark stage2, 2026-12-16).
# usage: tests/llvmc_const_operand.sh <sa-binary>
# `load HELLO+K` names the constant through a register operand. check and
# the interpreter (`sa run`) accepted it, but llvmc lowered the operand as
# an uninitialized register slot: "emit body failed ... op 4". Every route
# must now agree: check ok, build-exe ok, and the native exit code equals
# the interpreter's.
set -u
SA=${1:?usage: $0 <sa-binary>}
D=$(cd "$(dirname "$0")/llvmc_const_operand" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cd "$W"; cp "$D"/*.sa .
fail=0
for f in unused used; do
  "$SA" check $f.sa >check-$f.log 2>&1 || { echo "FAIL $f: check rejected"; cat check-$f.log; fail=1; continue; }
  "$SA" run $f.sa >run-$f.log 2>&1; ri=$?
  if ! "$SA" build-exe $f.sa -o $f.bin >build-$f.log 2>&1; then echo "FAIL $f: check ok, run rc=$ri, but build-exe failed:"; grep -m1 -i error build-$f.log; fail=1; continue; fi
  ./$f.bin; rn=$?
  if [ $ri -ne $rn ]; then echo "FAIL $f: interpreter rc=$ri native rc=$rn"; fail=1; else echo "PASS $f: check ok, build-exe ok, run rc=$ri == native rc=$rn"; fi
done
exit $fail
