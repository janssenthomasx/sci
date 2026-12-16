#!/bin/sh
# Portable, positive selection checks for the split native task runtime.
# No fixture directory or global compiler install is required.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$here"
# Context-switch primitives per host arch (aarch64 since hark stage2).
case "$(uname -m)" in
  aarch64|arm64) ctx=src/runtime/sa_task_ctx_aarch64.s ;;
  *) ctx=src/runtime/sa_task_ctx.s ;;
esac
for name in \
  'spawn and join counting' \
  'sleep parks and wakes' \
  'cooperative yield progress' \
  'unbuffered ping-pong ordering and close' \
  'default takes precedence over zero timeout' \
  'mutex count race oracle' \
  'rwlock readers overlap, writer excludes' \
  'once runs exactly once'
do
  if ! report=$(zig test src/runtime/sa_task_test_root.zig "$ctx" -lc --test-filter "$name" 2>&1); then
    printf '%s\n' "$report" >&2
    exit 1
  fi
  printf '%s\n' "$report"
  case "$report" in
    *"$name...OK"*) ;;
    *) printf 'Missing successful selected test: %s\n' "$name" >&2; exit 1 ;;
  esac
done
