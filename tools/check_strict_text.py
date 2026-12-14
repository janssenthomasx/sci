#!/usr/bin/env python3
"""Compile-only smoke test for --strict-text on a Linux host.

    python3 tools/check_strict_text.py --sa ./zig-out/bin/sa
    # Optionally add --baseline /path/to/prior/sa (same toolchain and flags),
    # or --check-only to exercise check without an LLVM backend.
    # Add --stage2 for the matched --jobs 1 and 2 admission matrix.
    # Or --normal-exit for a single static observation (Zig 0.17 / GNU
    # readelf, x86-64 Linux, host LLVM 14, no linking or target execution).

Run from a writable work disk with the usual host linker and SA stdlib.
Each case has its own project and flatten cache. The optional observation
also reads the compiler's output with Zig Clang and readelf. Generated
objects, libraries and executables are never run.
"""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile


# Both modules are legal. A strictly admitted first declaration does not
# cover its sibling. The flat fee is unrelated to its by-value argument,
# outside the current result-binding proof, not an invalid program.
CHARGE = """@export charge() -> i64:
    total = add 7, 3
    return total

"""
BODIES = {
    "signed": """@export quote(value: i64) -> i64:
    return value
""",
    "compatible": """@export flat_fee(value: i64) -> i64:
    return 7
""",
}
ENTRY = """
@main() -> i32:
    return 0
"""
PRODUCTS = {"build-obj": "orders.o", "build-exe": "orders", "build-lib": "liborders.a"}

# These are local projections, not calls. All are legal in default mode.
# Keep each uncovered contract in a separate module so the first gap
# cannot mask another. Locations count the declaration as instruction 0.
INTEGER_PROJECTIONS = {
    "project": ("""@export base_price(base: i32, tax: i32) -> i32:
    return base

@export final_fee(cost: i64, fee: i64) -> i64:
    return fee

@export middle_order(packed: u16, shipped: u16, due: u16) -> u16:
    return shipped

@export pick_quantity(packed: u32, shipped: u32, due: u32) -> u32:
    amount = shipped
    return amount
""", None),
    "different-width": ("""@export small_fee(base: u64, tax: u32) -> u32:
    return tax
""", None),
    "different-sign": ("""@export signed_fee(base: u32, tax: i32) -> i32:
    return tax
""", None),
    "typed-copy": ("""@export item_fee(total: u64, fee: i32, units: u32) -> i32:
    amount = fee
    return amount
""", None),
    "unrelated-literal": ("""@export set_fee(base: i32, tax: i32) -> i32:
    return 7
""", ("result_binding", 1)),
}


# An ordinary caller precedes its private leaf. The first leaf parameter
# is the caller's second input, including through the leaf's local copy.
# Copying a call result in the caller is legal but not signed by this edge.
INVOICE = """@export invoice(fee: i32, price: i32) -> i32:
    amount = call @base_price(price, fee)
    return amount

@base_price(base: i32, tax: i32) -> i32:
"""
INTEGER_CALLS = {
    "plain-call": (INVOICE + "    return base\n", None),
    "plain-call-copy": (INVOICE + "    quoted = base\n    return quoted\n", None),
    "plain-shared": (INVOICE + """    return base

@export quote(price: i32, fee: i32) -> i32:
    amount = call @base_price(price, fee)
    return amount
""", None),
    "plain-ordered": ("""@export invoice(fee: i32, price: i32) -> i32:
    quoted = call @base_price(price, fee)
    amount = call @base_price(fee, price)
    return amount

@base_price(base: i32, tax: i32) -> i32:
    return base
""", None),
    "plain-caller-copy": ("""@export invoice(fee: i32, price: i32) -> i32:
    amount = call @base_price(price, fee)
    billed = amount
    return billed

@base_price(base: i32, tax: i32) -> i32:
    return base
""", ("direct_call", 1)),
}


# Ordinary positive controls from src/verifier/text_schedule.zig. The CLI
# proves admission, not which internal edge fired or what a target would do.
FORK = """@export service_fee(priority: u8) -> u16:
    parcel = alloc 8
    br priority -> L_EXPRESS, L_BASIC
"""
BASIC = """L_BASIC:
    !parcel
    return 3
"""
EXPRESS = """L_EXPRESS:
    !parcel
    return 7
"""
MIXED = BODIES["signed"] + "\n" + FORK + BASIC + EXPRESS
STAGE2 = {
    "direct": """@export route_by_basic(weight: u64) -> u64:
    parcel = alloc 8
    ticket = &parcel
    !ticket
    !parcel
    return weight

@export route_by_copy(weight: u64) -> u64:
    copy = weight
    parcel = alloc 8
    store parcel+0, copy as u64
    quote = load parcel+0 as u64
    total = quote
    !parcel
    return total
""",
    "move": """@export pack() -> u32:
    carton = alloc 8
    parcel = carton
    !parcel
    return 3

@export weigh(weight: u64) -> u64:
    grams = weight
    small = alloc 8
    large = alloc 8
    envelope = small
    package = large
    !package
    !envelope
    return grams
""",
    "mixed": MIXED,
    "loop": BODIES["signed"] + """
@export route_by_rounds(again: u8, next_flag: u8, weight: u64) -> u64:
    parcel = alloc 8
    jmp L_ROUND
L_ROUND:
    ticket = &parcel
    !ticket
    page = alloc 8
    !page
    again = next_flag
    next_flag = 0
    br again -> L_ROUND, L_DONE
L_DONE:
    !parcel
    return weight
""",
    "transfer": """@credit(^voucher: ptr) -> u32:
    !voucher
    return 3

@export deposit() -> u32:
    parcel = alloc 8
    balance = call @credit(^parcel)
    return balance
""",
    "read": """@inspect_fee(&tag: ptr) -> u64:
    fee = load tag+0 as u64
    return fee

@export price_fee(value: u64) -> u64:
    parcel = alloc 8
    store parcel+0, value as u64
    quoted = call @inspect_fee(&parcel)
    !parcel
    return quoted
""",
    "question": """@subtotal(cents: u64) -> u64!:
    return cents

@export route_by_due(cents: u64) -> u64!:
    parcel = alloc 8
    !parcel
    price = call @subtotal(cents)
    amount = ?price
    stamp = alloc 8
    !stamp
    return amount
""",
}


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def outputs(folder, *, metadata=False):
    """Compare exact output sets/bytes; also detect rewriting on refusal."""
    result = {}
    for item in [folder, *sorted(folder.rglob("*"))]:
        name = str(item.relative_to(folder))
        if item.is_file():
            result[name] = hashlib.sha256(item.read_bytes()).hexdigest()
        if metadata:
            st = item.stat()
            result[(name, "stat")] = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    return result


def exercise(folder, args, verb, case, jobs, incremental, *, paired_source=None, missing=None):
    folder.mkdir()
    (folder / "scratch").mkdir()
    out = folder / "out"
    out.mkdir()
    native = verb != "check"
    source = paired_source
    if source is None:
        source = CHARGE + BODIES[case] + (ENTRY if verb == "build-exe" else "")
        if case == "compatible":
            missing = ("result_binding", 4)
    permitted = missing is None
    (folder / "orders.sa").write_text(source, encoding="utf-8")
    flags = [verb, "orders.sa", "--json", "--jobs", str(jobs)]
    if verb == "build-lib":
        exports = "".join(line for line in source.splitlines(True) if line.startswith("@export "))
        (folder / "orders.sai").write_text(exports, encoding="utf-8")
        flags += ["--kind", "static", "--contract", "orders.sai"]
    if native:
        flags += ["-o", "out/" + PRODUCTS[verb]]
        # Keep the original smoke test's two optimization levels. Matched
        # job-count comparisons must change only the job count.
        if jobs == 2 and paired_source is None:
            flags.append("--release-fast")
        if incremental:
            flags.append("--incremental")
    env = dict(os.environ, TMPDIR=str(folder / "scratch"), SA_STD_FLATTEN_CACHE_DIR=str(folder / "flat"))

    def run(compiler, step, strict, *, verdict_hit=None):
        context = f"{folder.name} / jobs={jobs} / {step}"
        refuse = strict and not permitted
        before = outputs(out, metadata=True) if refuse else None
        cmd = [compiler, *flags] + (["--strict-text"] if strict else [])
        p = subprocess.run(cmd, cwd=folder, env=env, capture_output=True, text=True, timeout=180)
        require(p.returncode == (1 if refuse else 0),
                f"{context}: exit {p.returncode}: {p.stdout[:400]} {p.stderr[:400]}")
        if refuse:
            report = json.loads(p.stderr)
            err = report["error"]
            require(not p.stdout and report["status"] == "error" and
                    err["name"] == "MissingStrictTextPermit" and
                    (err["reason"], err["instruction_index"]) == missing,
                    f"{context}: unexpected refusal: {report}")
            require(outputs(out, metadata=True) == before, f"{context}: refusal changed output")
            return
        if not native:
            report = json.loads(p.stdout)
            require(not p.stderr and report["status"] == "ok" and
                    report.get("strict_text", False) is strict, f"{context}: unexpected check: {report}")
            metrics = report["metrics"]
            if verdict_hit is not None:
                cache = metrics["cache"]
                require(cache["kind"] == "verdict" and cache["hit"] is verdict_hit,
                        f"{context}: unexpected check cache state: {cache}")
            return metrics["compile_tokens"], metrics["instruction_count"]
        primary = out / PRODUCTS[verb]
        require(primary.is_file() and primary.stat().st_size > 0, f"{context}: missing product")
        if verb == "build-lib":
            require((out / "orders.h").is_file(), f"{context}: missing static library header")
        return outputs(out)

    # Archive a successful invocation's outputs before the next comparison:
    # a zero exit that merely leaves an earlier product in place cannot pass.
    def archive(name):
        if native:
            out.rename(folder / name)
            out.mkdir()

    cold = run(args.sa, "strict cold", True, verdict_hit=False)
    if permitted:
        archive("cold")
    # A refused check must not have deposited a successful verdict. Observe
    # a real default-mode hit before verifying that strict still refuses.
    default = run(args.sa, "default", False, verdict_hit=permitted)
    if not native and not permitted:
        repeat = run(args.sa, "warm default", False, verdict_hit=True)
        require(repeat == default, f"{folder.name}: default check changed on hit")
    if permitted:
        archive("default")
    warm = run(args.sa, "strict after default", True, verdict_hit=True)
    if permitted:
        require(cold == default == warm, f"{folder.name}: strict/default mismatch")
    archive("warm")
    if not permitted and native:
        run(args.sa, "strict warm empty destination", True)
    if args.baseline:
        baseline = run(args.baseline, "baseline default", False)
        require(default == baseline, f"{folder.name}: default changed relative to baseline")
    print(f"ok {folder.name}: jobs={jobs}, default accepted, strict cold/warm " +
          ("matched" if permitted else f"refused ({missing[0]} at {missing[1]})"), flush=True)
    return default


def acceptance(root, args, modes):
    pairs = 0
    for verb, incremental in modes:
        if verb == "build-exe":
            cases = {"mixed": FORK + EXPRESS + BASIC}
        elif incremental or verb == "build-lib":
            cases = {"mixed": MIXED}
        else:
            cases = STAGE2
        paired = {key: (body, None) for key, body in cases.items()}
        if not incremental:
            paired.update(INTEGER_PROJECTIONS)
            paired.update(INTEGER_CALLS)
        for label, (source, missing) in paired.items():
            if verb == "build-exe":
                source += ENTRY
            name = f"stage2-{verb}-{label}" + ("-incremental" if incremental else "")
            folder = root / name
            # Same absolute source/output paths for both runs; moving the
            # complete project aside gives each a fresh local cache.
            first = exercise(folder, args, verb, label, 1, incremental, paired_source=source, missing=missing)
            folder.rename(root / (name + "-j1"))
            second = exercise(folder, args, verb, label, 2, incremental, paired_source=source, missing=missing)
            require(first == second, f"{name}: jobs=1/2 mismatch")
            detail = "check metrics" if verb == "check" else f"{len(first)} output files"
            print(f"paired {name}: {detail} matched", flush=True)
            pairs += 1
    print(f"stage2: {pairs} matched job pairs; compiler results only")
    return pairs * 2


def observe_exit_ir(ir):
    """One known -g shape only; other renderings are unverified, not bugs."""
    def only(pattern, data):
        hits = re.findall(pattern, data, flags=re.M)
        require(len(hits) == 1, f"unverified exit shape: {pattern}")
        return hits[0]

    value = r"(%[\w.$-]+)"
    arg, scope, body = only(r"^define i64 @route_by_basic\(i64 " + value +
                            r"\) !dbg !(\d+) \{\n([\s\S]*?)^\}", ir)
    entry = body.split("\n\n", 1)[0]

    def slot(name):
        tag = only(r'^!(\d+) = !DILocalVariable\(name: "' + name +
                   r'",[^\n]*scope: !' + scope + ",", ir)
        return re.escape(only(r"#dbg_declare\(ptr " + value + ", !" + tag + ",", entry))

    weight, owner, view = (slot(v) for v in ("weight", "parcel", "ticket"))
    require(len({weight, owner, view}) == 3, "expected three distinct local slots")
    # Match actual values and the non-null edge, not source line numbers.
    entry = re.sub(r", !dbg !\d+|, align 8", "", entry)
    root, _, ready = only(
        r"^  store i64 " + re.escape(arg) + r", ptr " + weight + r"\n"
        r"  " + value + r" = call ptr @malloc\(i64 8\)\n"
        r"  " + value + r" = icmp eq ptr \1, null\n"
        r"  br i1 \2, label %[\w.$-]+, label %([\w.$-]+)$", entry)
    require(entry.count(" call ") == 1, "unexpected entry calls")
    block = only("^" + re.escape(ready) + r":[^\n]*\n((?:  [^\n]+\n)+)", body)
    block = re.sub(r", !dbg !\d+|, align 8", "", block)
    # Keep the owner store, view copy and later owner reload separate.
    # This is the entire normal block: no unexamined call or hidden store.
    pattern = (
        r"  " + value + r" = ptrtoint ptr " + re.escape(root) + r" to i64\n"
        r"  store i64 \1, ptr " + owner + r"\n"
        r"  " + value + r" = load i64, ptr " + owner + r"\n"
        r"  " + value + r" = inttoptr i64 \2 to ptr\n"
        r"  " + value + r" = ptrtoint ptr \3 to i64\n"
        r"  store i64 \4, ptr " + view + r"\n"
        r"  " + value + r" = load i64, ptr " + owner + r"\n"
        r"  " + value + r" = inttoptr i64 \5 to ptr\n"
        r"  call void @free\(ptr \6\)\n"
        r"  " + value + r" = load i64, ptr " + weight + r"\n"
        r"  ret i64 \7\n")
    require(re.fullmatch(pattern, block), "unverified owner/view/return value chain")


def observe_exit_object(elf):
    """Independent cross-check: only .text relocations inside this symbol."""
    text = re.findall(r"^\s*\[\s*(\d+)\] \.text\s+PROGBITS", elf, re.M)
    symbols = re.findall(r"^\s*\d+:\s+(\w+)\s+(\d+) FUNC\s+GLOBAL\s+DEFAULT\s+(\d+) route_by_basic$", elf, re.M)
    require(len(symbols) == 1 and text == [symbols[0][2]], "expected one route_by_basic in .text")
    start, size, _ = symbols[0]
    begin = int(start, 16)
    tables = re.findall(r"^Relocation section '\.rela\.text'[^\n]*\n([^\n]+(?:\n[^\n]+)*)", elf, re.M)
    require(len(tables) == 1, "unverified .rela.text")
    entries = re.findall(r"^([0-9a-fA-F]+)\s+\w+\s+R_X86_64_\w+\s+\w+\s+(malloc|free)\b", tables[0], re.M)
    calls = sorted((int(offset, 16), name) for offset, name in entries if begin <= int(offset, 16) < begin + int(size))
    require([name for _, name in calls] == ["malloc", "free"], "unverified allocator relocations")


def normal_exit(root, args):
    """Compare one source contract with static evidence; never run the target."""
    reference = None
    for n, compiler in enumerate([args.sa] + ([args.baseline] if args.baseline else [])):
        for jobs in (1, 2):
            folder = root / "observe"
            folder.mkdir()
            for name in ("out", "scratch"):
                (folder / name).mkdir()
            (folder / "orders.sa").write_text(STAGE2["direct"], encoding="utf-8")
            env = dict(os.environ, LC_ALL="C", TMPDIR=str(folder / "scratch"),
                       SA_STD_FLATTEN_CACHE_DIR=str(folder / "flat"))

            def run(*cmd):
                p = subprocess.run(cmd, cwd=folder, env=env, capture_output=True, text=True, timeout=180)
                require(p.returncode == 0, f"unverified: {cmd[0]}: {p.stderr[:400]}")
                return p.stdout

            flags = ["orders.sa", "--json", "--jobs", str(jobs), "--strict-text"]
            report = json.loads(run(compiler, "check", *flags))
            require(report["status"] == "ok" and report["strict_text"] is True, "no strict check")
            run(compiler, "build-obj", *flags, "-g", "-o", "out/orders.o")
            files = outputs(folder / "out")
            require(sorted(files) == ["orders.o", "orders.o.sa.bc"], "expected object and bitcode")
            # Zig's Clang normalizes the bitcode rendering, including the
            # target triple. Inspect the original object independently.
            run("zig", "cc", "-S", "-emit-llvm", "-Xclang", "-disable-llvm-passes",
                "out/orders.o.sa.bc", "-o", "observe.ll")
            observe_exit_ir((folder / "observe.ll").read_text(encoding="utf-8"))
            observe_exit_object(run("readelf", "-WSrs", "out/orders.o"))
            require(files == outputs(folder / "out"), "inspection changed compiler outputs")
            if reference is None:
                reference = files
            require(files == reference, "object or bitcode differs from first run")
            folder.rename(root / f"observe-{n}-{jobs}")
            print(f"ok normal exit compiler={n} jobs={jobs}: owner reload, one free, scalar return")
    print("matched native artifacts; static observation only; no generated target executed")


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--sa", required=True, type=Path, help="trusted sa compiler path")
    cli.add_argument("--baseline", type=Path, help="optional trusted same-toolchain reference compiler")
    cli.add_argument("--work-dir", type=Path, default=Path.cwd())
    cli.add_argument("--check-only", action="store_true")
    cli.add_argument("--stage2", action="store_true",
                     help="also compare signed and compatibility-only modules at identical optimization across jobs=1/2")
    cli.add_argument("--normal-exit", action="store_true",
                     help="only inspect a known debug object and bitcode (Linux x86-64, Zig 0.17, GNU readelf)")
    args = cli.parse_args()
    args.sa = args.sa.resolve(strict=True)
    if args.baseline:
        args.baseline = args.baseline.resolve(strict=True)
    modes = [("check", False)]
    if not args.check_only:
        modes += [(verb, False) for verb in PRODUCTS]
        modes += [("build-obj", True), ("build-exe", True)]
    with tempfile.TemporaryDirectory(dir=args.work_dir.resolve(), prefix="strict-text-") as temp:
        if args.normal_exit:
            if args.check_only or args.stage2:
                cli.error("--normal-exit is separate from --check-only and --stage2")
            return normal_exit(Path(temp), args)
        for verb, incremental in modes:
            for jobs in (1, 2):
                for case in BODIES:
                    name = f"{verb}-j{jobs}-{case}" + ("-incremental" if incremental else "")
                    exercise(Path(temp) / name, args, verb, case, jobs, incremental)
        groups = len(modes) * 2 * len(BODIES)
        if args.stage2:
            groups += acceptance(Path(temp), args, modes)
    print(f"passed {groups} groups; no generated target executed")


if __name__ == "__main__":
    main()
