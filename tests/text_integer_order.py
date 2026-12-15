"""Ordinary native text ordering on same-width arguments, IR only.

    python3 <repo>/tests/text_integer_order.py emit > order.sa
    sa check order.sa
    sa build-obj order.sa --no-incremental -o order.o
    llvm-dis-14 -o - order.o.sa.bc | python3 <repo>/tests/text_integer_order.py check

Repeat with --release-fast. No calls, constants or executable entry point.
"""

import re
import sys


def cases():
    # Each predicate sees all declaration pairings and all three widths.
    for i, op in enumerate(("slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge")):
        for j, (ls, rs) in enumerate(("ii", "uu", "iu", "ui")):
            bits = (8, 16, 32)[(i + j) % 3]
            yield f"order_{op}_{ls}{bits}_{rs}{bits}", op, bits, ls, rs


def emit():
    for name, op, bits, ls, rs in cases():
        print(f"@export {name}(left: {ls}{bits}, right: {rs}{bits}) -> i1:")
        print(f"    result = {op} left, right")
        print("    return result\n")


def check(ir):
    count = 0
    for name, op, bits, _, _ in cases():
        header = rf"^define [^@\n]*\bi1 @{name}\(i{bits} (%[\w.]+), i{bits} (%[\w.]+)\)[^\n]*\{{\n"
        func = re.search(header + r"(.*?)^\}", ir, re.M | re.S)
        if not func:
            raise SystemExit(f"missing {name} signature")
        left, right, body = func.groups()
        # LLVM may canonicalize an ordered comparison by swapping arguments.
        inverse = op[0] + {"lt": "gt", "le": "ge", "gt": "lt", "ge": "le"}[op[1:]]
        actual = re.search(rf"^\s*(%[\w.]+) = icmp (\w+) i{bits} (%[\w.]+), (%[\w.]+)\s+ret i1 \1\s*$", body, re.M)
        if not actual or actual.groups()[1:] not in ((op, left, right), (inverse, right, left)):
            raise SystemExit(f"{name}: expected returned {op} of original i{bits} arguments")
        count += 1
    print(f"{count} native integer comparisons checked")


if __name__ == "__main__":
    if sys.argv[1:] == ["emit"]:
        emit()
    elif sys.argv[1:] == ["check"]:
        check(sys.stdin.read())
    else:
        raise SystemExit("usage: text_integer_order.py emit|check")
