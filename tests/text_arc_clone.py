"""Inspect ARC_CLONE and ARC_CLONE_OUT in a normal single-owner program.

With this checkout's sa_std/ on the import path:
  python3 <repo>/tests/text_arc_clone.py emit > copies.sa
  sa check copies.sa
  sa build-obj copies.sa --no-incremental -o copies.o
  llvm-dis-14 -o - copies.o.sa.bc | python3 <repo>/tests/text_arc_clone.py check

Repeat with -g and --release-fast. No target execution or special counts.
"""

import re
import sys

SOURCE = """@import "sa_std/core/arc.sa"

@export count_copies(weight: u64) -> u64:
L_ENTRY:
    EXPAND ARC_NEW parcel, weight
    !weight
    EXPAND ARC_CLONE parcel
    EXPAND ARC_CLONE_OUT copy, parcel
    EXPAND ARC_STRONG_COUNT count, parcel
    extra = atomic_rmw_sub copy+ArcBox_strong, 1 as u64 acq_rel
    !extra
    !copy
    first = atomic_rmw_sub parcel+ArcBox_strong, 1 as u64 acq_rel
    !first
    owner = atomic_rmw_sub parcel+ArcBox_strong, 1 as u64 acq_rel
    !owner
    implicit_weak = atomic_rmw_sub parcel+ArcBox_weak, 1 as u64 acq_rel
    !implicit_weak
    !parcel
    return count
"""


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def check(body, name):
    def block(part):
        label = f"L_ARC_CLONE_{part}_{name}"
        match = re.search(rf"^{label}:.*?\n(.*?)(?:\n\n|\Z)", body, re.M | re.S)
        require(match, f"missing {label}")
        return match[1]

    read, attempt, overflow = block("READ"), block("TRY"), block("OVERFLOW")
    require(re.search(r"load atomic i64, .* monotonic,", read) and
            re.search(r"icmp eq i64 %\w+, -1\b", read) and
            f"label %L_ARC_CLONE_OVERFLOW_{name}, label %L_ARC_CLONE_TRY_{name}" in read,
            f"{name}: missing guard before increment")
    require("@panic_msg(i32 1501" in overflow and "unreachable" in overflow,
            f"{name}: changed clone limit diagnostic")
    cas = re.search(r"(%\w+) = cmpxchg [^,\n]+, i64 (%\w+), i64 (%\w+) acq_rel monotonic,", attempt)
    require(cas, f"{name}: missing conditional increment")
    success = re.search(rf"(%\w+) = extractvalue \{{ i64, i1 \}} {cas[1]}, 1\b", attempt)
    require(success, f"{name}: no CAS success bit")
    if "%sa_slot" in read:
        require(f", label %L_ARC_CLONE_RETRY_{name}" in attempt and
                f"br label %L_ARC_CLONE_READ_{name}" in block("RETRY"),
                f"{name}: contention must recheck the count")
    else:
        require(f"{cas[2]} = load atomic i64," in read and
                re.search(rf"{cas[3]} = add (?:nuw )?i64 {cas[2]}, 1\b", attempt),
                f"{name}: expected observed count plus one")
        require(re.search(rf"br i1 {success[1]}, label %\w+, label %L_ARC_CLONE_READ_{name}", attempt),
                f"{name}: CAS failure must reload")


if __name__ == "__main__":
    if sys.argv[1:] == ["emit"]:
        sys.stdout.write(SOURCE)
    elif sys.argv[1:] == ["check"]:
        fn = re.search(r"^define [^@\n]*@count_copies\([^\n]*\{\n(.*?)^\}", sys.stdin.read(), re.M | re.S)
        require(fn and fn[1].count(" = cmpxchg ") == 2 and "atomicrmw add " not in fn[1],
                "each clone needs one conditional increment site")
        for register in ("parcel", "copy"):
            check(fn[1], register)
        print("both strong clone IR paths checked")
    else:
        raise SystemExit("usage: text_arc_clone.py emit|check")
