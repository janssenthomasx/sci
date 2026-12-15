"""Check the standard library's single-thread ARC promotion in text-generated IR.

Use an isolated project with this checkout's sa_std/ on its import path:
  python3 <repo>/tests/text_arc_upgrade.py emit > receipt.sa
  sa check receipt.sa
  sa build-obj receipt.sa --no-incremental -o receipt.o
  llvm-dis-14 -o - receipt.o.sa.bc | python3 <repo>/tests/text_arc_upgrade.py check

Repeat with -g and --release-fast. No linking, execution, or race simulation.
"""

import re
import sys

# The original owner remains live throughout. Balance the single local clone,
# one weak handle and both initial counts. Only the downgrade adds to weak.
SOURCE = """@import "sa_std/core/arc.sa"

@export parcel_views(weight: u64) -> u64:
L_ENTRY:
    EXPAND ARC_NEW parcel, weight
    !weight
    EXPAND ARC_DOWNGRADE receipt, parcel
    EXPAND ARC_WEAK_UPGRADE duplicate, ready, receipt
    EXPAND ARC_STRONG_COUNT views, parcel
    acquired = eq ready, 1
    br acquired -> L_RELEASE_EXTRA, L_RELEASE_RECEIPT
L_RELEASE_EXTRA:
    prior = atomic_rmw_sub duplicate+ArcBox_strong, 1 as u64 acq_rel
    !prior
    jmp L_RELEASE_RECEIPT
L_RELEASE_RECEIPT:
    !acquired
    !ready
    !duplicate
    weak_total = atomic_rmw_sub receipt+ArcBox_weak, 1 as u64 acq_rel
    !weak_total
    !receipt
    one_owner = atomic_rmw_sub parcel+ArcBox_strong, 1 as u64 acq_rel
    !one_owner
    implicit_weak = atomic_rmw_sub parcel+ArcBox_weak, 1 as u64 acq_rel
    !implicit_weak
    !parcel
    return views
"""


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def check(ir):
    function = re.search(r"^define [^@\n]*@parcel_views\([^\n]*\{\n(.*?)^\}", ir, re.M | re.S)
    require(function, "missing parcel_views")
    body = function[1]

    def block(part):
        name = "L_ARC_WEAK_UPGRADE_" + part + "_duplicate"
        match = re.search(rf"^{name}:.*?\n(.*?)(?:\n\n|\Z)", body, re.M | re.S)
        require(match, f"missing {part} block")
        return match[1]

    read, attempt = block("READ"), block("TRY")
    require(re.search(r"load atomic i64, .* acquire,", read), "missing acquire observation")
    require("atomicrmw add " not in read + attempt, "unconditional promotion")
    require(body.count(" = cmpxchg ") == 1, "expected exactly one conditional update site")
    change = re.search(r"(%\w+) = cmpxchg [^,\n]+, i64 (%\w+), i64 (%\w+) acq_rel acquire,", attempt)
    require(change, "wrong CAS or memory orders")
    claimed = re.search(rf"(%\w+) = extractvalue \{{ i64, i1 \}} {change[1]}, 1\b", attempt)
    require(claimed, "missing CAS success bit")
    branch = re.search(r"br i1 (%\w+), label %([\w.]+), label %([\w.]+)", attempt)
    require(branch and branch[2] in ("L_ARC_WEAK_UPGRADE_STORE_duplicate", "L_RELEASE_EXTRA"),
            "success must select the acquired handle")
    if branch[3] == "L_ARC_WEAK_UPGRADE_RETRY_duplicate":
        require("br label %L_ARC_WEAK_UPGRADE_READ_duplicate" in block("RETRY"), "missing reload")
    else:
        require(branch[3] == "L_ARC_WEAK_UPGRADE_READ_duplicate", "failed CAS must reload")

    if "%sa_slot" in read:  # Debug keeps the typed results in slots.
        require(block("NONE").count("store i64 0,") == 2, "missing empty result pair")
        require("store i64 1," in block("STORE"), "missing success result")
    else:
        require(branch[1] == claimed[1], "branch must consume the CAS success bit")
        require(f"{change[2]} = load atomic i64," in read, "CAS must compare the observed value")
        require(re.search(rf"{change[3]} = add (?:nuw )?i64 {change[2]}, 1\b", attempt),
                "CAS must add exactly one")
    if "switch i64" in read:  # ReleaseFast folds the two guards into a switch.
        require("i64 0, label %L_ARC_WEAK_UPGRADE_END_duplicate" in read and
                "i64 -1, label %L_ARC_WEAK_UPGRADE_OVERFLOW_duplicate" in read,
                "wrong zero or overflow destination")
    else:
        require(re.search(r"icmp (?:eq|ne) i64 %\w+, 0(?:,|\n)", read) and
                re.search(r"label %L_ARC_WEAK_UPGRADE_(?:NONE|END)_duplicate", read),
                "missing empty-count guard")
        guard = block("CHECK")
        require(re.search(r"icmp eq i64 %\w+, -1(?:,|\n)", guard) and
                "label %L_ARC_WEAK_UPGRADE_OVERFLOW_duplicate" in guard,
                "missing pre-increment overflow guard")
    require("@panic_msg(i32 1505" in block("OVERFLOW"), "changed overflow contract")


if __name__ == "__main__":
    if sys.argv[1:] == ["emit"]:
        sys.stdout.write(SOURCE)
    elif sys.argv[1:] == ["check"]:
        check(sys.stdin.read())
        print("ARC promotion: checked conditional increment and retry IR")
    else:
        raise SystemExit("usage: text_arc_upgrade.py emit|check")
