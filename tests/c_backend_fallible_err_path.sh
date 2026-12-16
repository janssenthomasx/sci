#!/bin/bash
# C backend `?` error path (hark stage2, 2026-12-16).
# usage: tests/c_backend_fallible_err_path.sh <sa-binary>
# Builds tests/c_backend_fallible/prog.sa through llvmc (build-obj) and
# through the C backend (build-c), links both with the same host externs,
# and requires identical output on the success and the failure path, equal
# to the expected files. Set CC (default cc), e.g. CC="zig cc". Before the fix build-c lowered `?q` to a plain
# copy (no failure branch) and stubbed every extern with a trap.
set -u
SA=${1:?usage: $0 <sa-binary>}
D=$(cd "$(dirname "$0")/c_backend_fallible" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cd "$W"; cp "$D"/*.sa "$D"/*.c .
fail=0
"$SA" build-obj prog.sa -o prog.o >build-obj.log 2>&1 || { echo "FAIL build-obj"; cat build-obj.log; exit 1; }
${CC:-cc} -o run_llvmc main_llvmc.c prog.o host.c >cc1.log 2>&1 || { echo "FAIL link llvmc"; cat cc1.log; exit 1; }
"$SA" build-c prog.sa -o gen.c >build-c.log 2>&1 || { echo "FAIL build-c"; cat build-c.log; exit 1; }
X=""; grep -q sa_fstatus_cell gen.c || { X=-DHARK_NO_STATUS_CELL; echo "NOTE build-c output has no fallible status channel"; }
${CC:-cc} $X -o run_c main_c.c host.c -lm >cc2.log 2>&1 || { echo "FAIL compile C route"; cat cc2.log; exit 1; }
for mode in ok err; do
  f=0; [ $mode = err ] && f=1
  HARK_FAIL=$f ./run_llvmc >llvmc-$mode.txt 2>&1; r1=$?
  HARK_FAIL=$f ./run_c >c-$mode.txt 2>&1; r2=$?
  if [ $r1 -ne 0 ] || [ $r2 -ne 0 ]; then echo "FAIL $mode: rc llvmc=$r1 c=$r2"; cat c-$mode.txt; fail=1; continue; fi
  if ! diff -u "$D/expected-$mode.txt" llvmc-$mode.txt; then echo "FAIL $mode: llvmc differs from expected"; fail=1; fi
  if ! diff -u llvmc-$mode.txt c-$mode.txt; then echo "FAIL $mode: build-c differs from llvmc"; fail=1; else echo "PASS $mode: build-c == llvmc"; fi
done
exit $fail
