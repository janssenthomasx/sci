#!/usr/bin/env python3
"""Compile-only smoke test for --strict-text on a Linux host.

    python3 tools/check_strict_text.py --sa ./zig-out/bin/sa
    # Optionally add --baseline /path/to/prior/sa (same toolchain and flags),
    # or --check-only to exercise check without an LLVM backend.
    # Add --stage2 for the signed-body matrix with matched --jobs 1 and 2.

Run from a writable work disk with the usual host linker and SA stdlib.
Each case has its own project and flatten cache. Only the supplied compilers
are invoked; objects, libraries and executables are compared, never run.
"""

import argparse
import hashlib
import json
import os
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


def exercise(folder, args, verb, case, jobs, incremental, *, paired_source=None):
    folder.mkdir()
    (folder / "scratch").mkdir()
    out = folder / "out"
    out.mkdir()
    native = verb != "check"
    permitted = case == "signed"
    source = paired_source
    if source is None:
        source = CHARGE + BODIES[case] + (ENTRY if verb == "build-exe" else "")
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
                    err["reason"] == "result_binding" and err["instruction_index"] == 4,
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
          ("matched" if permitted else "refused (result_binding)"), flush=True)
    return default


def acceptance(root, args, modes):
    pairs = 0
    for verb, incremental in modes:
        if verb == "build-exe":
            cases = {"mixed": FORK + EXPRESS + BASIC + ENTRY}
        elif incremental or verb == "build-lib":
            cases = {"mixed": MIXED}
        else:
            cases = STAGE2
        for label, source in cases.items():
            name = f"stage2-{verb}-{label}" + ("-incremental" if incremental else "")
            folder = root / name
            # Same absolute source/output paths for both runs; moving the
            # complete project aside gives each a fresh local cache.
            first = exercise(folder, args, verb, "signed", 1, incremental, paired_source=source)
            folder.rename(root / (name + "-j1"))
            second = exercise(folder, args, verb, "signed", 2, incremental, paired_source=source)
            require(first == second, f"{name}: jobs=1/2 mismatch")
            detail = "check metrics" if verb == "check" else f"{len(first)} output files"
            print(f"paired {name}: {detail} matched", flush=True)
            pairs += 1
    print(f"stage2: {pairs} matched job pairs; compiler results only")
    return pairs * 2


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--sa", required=True, type=Path, help="trusted sa compiler path")
    cli.add_argument("--baseline", type=Path, help="optional trusted same-toolchain reference compiler")
    cli.add_argument("--work-dir", type=Path, default=Path.cwd())
    cli.add_argument("--check-only", action="store_true")
    cli.add_argument("--stage2", action="store_true",
                     help="also compare signed modules at identical optimization across jobs=1/2")
    args = cli.parse_args()
    args.sa = args.sa.resolve(strict=True)
    if args.baseline:
        args.baseline = args.baseline.resolve(strict=True)
    modes = [("check", False)]
    if not args.check_only:
        modes += [(verb, False) for verb in PRODUCTS]
        modes += [("build-obj", True), ("build-exe", True)]
    with tempfile.TemporaryDirectory(dir=args.work_dir.resolve(), prefix="strict-text-") as temp:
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
