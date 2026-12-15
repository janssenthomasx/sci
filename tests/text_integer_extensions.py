"""Native text integer conversion, IR only (run from a fresh build directory).

    python3 <repo>/tests/text_integer_extensions.py emit > widths.sa
    sa check widths.sa
    sa build-obj widths.sa --no-incremental -o widths.o
    llvm-dis-14 -o - widths.o.sa.bc | python3 <repo>/tests/text_integer_extensions.py check

Repeat with --release-fast. Add "to-fp" to both the emit and check commands
to cover explicit signed/unsigned integer conversion to f32 and f64.
Exported functions keep each cast observable; the
fixture has no calls, integer literals, or executable entry point.
"""

import re
import sys


def cases(to_fp):
    if to_fp:
        for bits in (8, 16, 32, 64):
            for sign in ("i", "u"):
                for op in ("sitofp", "uitofp"):
                    for target in ("f32", "f64"):
                        yield f"{op}_{sign}{bits}_to_{target}", op, sign, bits, target
        return
    for narrow, wide in ((8, 16), (8, 32), (8, 64), (16, 32), (16, 64), (32, 64)):
        for sign in ("i", "u"):
            for op in ("sext", "zext"):
                name = f"{op}_{sign}{narrow}_to_i{wide}"
                yield name, op, sign, narrow, f"i{wide}"


def emit(to_fp):
    for name, op, sign, narrow, target in cases(to_fp):
        print(f"@export {name}(source: {sign}{narrow}) -> {target}:")
        print(f"    value = {op} source as {target}")
        print("    return value\n")


def check(ir, to_fp):
    functions = dict(re.findall(r"^define [^@\n]*@(\w+)\([^\n]*\{\n(.*?)^\}", ir, re.M | re.S))
    count = 0
    for name, op, _, narrow, target in cases(to_fp):
        dest = {"f32": "float", "f64": "double"}.get(target, target)
        body = functions.get(name, "")
        # Check the returned SSA value, not a matching instruction elsewhere.
        expected = rf"^\s*(%[\w.]+) = {op} i{narrow} %[\w.]+ to {dest}\s+ret {dest} \1\s*$"
        if not re.search(expected, body, re.M):
            raise SystemExit(f"{name}: expected returned {op} i{narrow} to {dest}")
        count += 1
    label = "integer-to-float conversions" if to_fp else "integer extensions"
    print(f"{count} native {label} checked")


if __name__ == "__main__":
    if sys.argv[1:] not in (["emit"], ["check"], ["emit", "to-fp"], ["check", "to-fp"]):
        raise SystemExit("usage: text_integer_extensions.py emit|check [to-fp]")
    if sys.argv[1] == "emit":
        emit(len(sys.argv) == 3)
    else:
        check(sys.stdin.read(), len(sys.argv) == 3)
