"""Check IR for ordinary small allocations, without linking or running them.

    python3 <repo>/tests/text_alloc_initialization.py emit > packing.sa
    sa check packing.sa
    sa build-obj packing.sa -g --no-incremental -o packing.o
    llvm-dis-14 -o - packing.o.sa.bc | python3 <repo>/tests/text_alloc_initialization.py check

Also check the default and --release-fast variants in place of -g.
"""

import re
import sys

SOURCE = """@export new_package(weight: u32) -> ^ptr:
    package = alloc 24
    store package+0, weight as u32
    !weight
    return package

@export new_label(length: u8) -> ^ptr:
    label = alloc length
    !length
    return label
"""


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def check(ir, name):
    function = re.search(rf"^define [^@\n]*@{name}\([^\n]*\{{\n(.*?)^\}}", ir, re.M | re.S)
    require(function, f"missing function {name}")
    body = re.sub(r", !dbg !\d+|;[^\n]*", "", function[1])
    entry, failed, ready = re.split(r"^alloc_(?:failed|ready):", body, flags=re.M)
    # No use of the pointer between the allocation and the conditional jump.
    guard = re.search(
        r"(%\w+) = [^\n]*@malloc\([^\n]*\)\s+"
        r"(%\w+) = icmp eq (?:i8\*|ptr) \1, null\s+"
        r"br i1 \2, label %alloc_failed, label %alloc_ready\s*$",
        entry,
    )
    require(guard, f"{name}: expected a checked allocation")
    require(re.fullmatch(r"\s*(?:tail )?call (?:fastcc )?void @panic_msg\([^\n]*\)\s+unreachable\s*", failed),
            f"{name}: expected a terminal allocator diagnostic")
    # ReleaseFast can specialize the internal handler to a zero-argument
    # function. In that case the exit code is folded to 128 + 1704.
    require("@panic_msg(i32 1704," in failed or
            ("@panic_msg()" in failed and "@exit(i32 1832)" in ir),
            f"{name}: expected the heap allocation panic contract")
    if "%sa_slot" in entry:
        require(re.search(rf"(%\w+) = ptrtoint (?:i8\*|ptr) {re.escape(guard[1])} to i64\s+store i64 \1,", ready),
                f"{name}: expected slot assignment in the success block")
    if name == "new_package":
        require("@malloc(i64 24)" in entry and "store i32 " in ready,
                f"{name}: expected package field initialization on success")
    else:
        require(re.search(r"select i1 %\w+, i(8|64) 1, i\1 %\w+", entry),
                f"{name}: expected minimum physical storage for an empty label")
    require(re.search(r"ret (?:i8\*|ptr) %", ready), f"{name}: missing owned return")


if __name__ == "__main__":
    if sys.argv[1:] == ["emit"]:
        sys.stdout.write(SOURCE)
    elif sys.argv[1:] == ["check"]:
        module = sys.stdin.read()
        for function_name in ("new_package", "new_label"):
            check(module, function_name)
        print("two native text allocation IR paths checked")
    else:
        raise SystemExit("usage: text_alloc_initialization.py emit|check")
