"""Native text widening, IR only (run from a fresh build directory).

    python3 <repo>/tests/text_integer_extensions.py emit > widths.sa
    sa check widths.sa
    sa build-obj widths.sa --no-incremental -o widths.o
    llvm-dis-14 -o - widths.o.sa.bc | python3 <repo>/tests/text_integer_extensions.py check

Repeat with --release-fast. Exported functions keep each cast observable; the
fixture has no calls, integer literals, or executable entry point.
"""

import re
import sys


def cases():
    for narrow, wide in ((8, 16), (8, 32), (8, 64), (16, 32), (16, 64), (32, 64)):
        for sign in ("i", "u"):
            for op in ("sext", "zext"):
                name = f"{op}_{sign}{narrow}_to_i{wide}"
                yield name, op, sign, narrow, wide


def emit():
    for name, op, sign, narrow, wide in cases():
        print(f"@export {name}(source: {sign}{narrow}) -> i{wide}:")
        print(f"    value = {op} source as i{wide}")
        print("    return value\n")


def check(ir):
    functions = dict(re.findall(r"^define [^@\n]*@(\w+)\([^\n]*\{\n(.*?)^\}", ir, re.M | re.S))
    count = 0
    for name, op, _, narrow, wide in cases():
        body = functions.get(name, "")
        # Check the returned SSA value, not a matching instruction elsewhere.
        expected = rf"^\s*(%[\w.]+) = {op} i{narrow} %[\w.]+ to i{wide}\s+ret i{wide} \1\s*$"
        if not re.search(expected, body, re.M):
            raise SystemExit(f"{name}: expected returned {op} i{narrow} to i{wide}")
        count += 1
    print(f"{count} native integer extensions checked")


if __name__ == "__main__":
    if sys.argv[1:] == ["emit"]:
        emit()
    elif sys.argv[1:] == ["check"]:
        check(sys.stdin.read())
    else:
        raise SystemExit("usage: text_integer_extensions.py emit|check")
