#!/usr/bin/env python3
"""Acceptance probe: directory-root scoped whole-file reads.

Creates only tiny, short-lived files in a private fixture. Verifies that a
single granted directory root authorizes recursive child reads without
per-file broker descriptors, while escapes and ungranted paths are denied.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ap = argparse.ArgumentParser()
ap.add_argument("archive", type=Path)
ap.add_argument("libdir", type=Path)
ap.add_argument("work", type=Path)
ap.add_argument("--only", help="run only the named mode")
ap.add_argument("--keep", action="store_true", help="keep the fixture for debugging")
o = ap.parse_args()
home = Path(__file__).resolve().parent
o.work.mkdir(parents=True, exist_ok=True)

@contextlib.contextmanager
def stage_dir():
    if o.keep:
        p = Path(tempfile.mkdtemp(dir=o.work, prefix="dir-read-scope-"))
        yield p
    else:
        with tempfile.TemporaryDirectory(dir=o.work, prefix="dir-read-scope-") as p:
            yield Path(p)


with stage_dir() as root:
    exe = root / "check"
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SA_POLICY_") and k != "SA_AUDIT_FILE"}
    env["TMPDIR"] = str(root)
    # zig cc supplies compiler_rt (__cmptf2 etc.) referenced by the Zig
    # archive; a bare system cc on this host does not.
    compiler = os.environ.get("SA_PROBE_CC", "zig cc").split()
    subprocess.run(
        compiler + ["-Wall", "-Wextra", "-Werror",
         "-I" + str(home.parents[1] / "src/runtime"),
         str(home / "dir-read-scope.c"), str(o.archive), "-no-pie",
         "-Wl,--gc-sections", "-L" + str(o.libdir),
         "-licuuc", "-licudata", "-lm", "-lpthread", "-ldl", "-lz",
         "-o", str(exe)],
        check=True, env=env)

    def setup(case: Path) -> None:
        (case / "data" / "a" / "b" / "c").mkdir(parents=True)
        for i in range(40):
            (case / "data" / f"f{i:02d}.txt").write_bytes(f"f{i:02d}\n".encode())
        (case / "data" / "a" / "b" / "c" / "note.txt").write_bytes(b"nested\n")
        (case / "data" / "bin.dat").write_bytes(bytes(range(256)))
        (case / "secret.txt").write_bytes(b"SECRET\n")
        (case / "approved.txt").write_bytes(b"hello\n")
        (case / "data" / "link").symlink_to("../secret.txt")
        (case / "data" / "abs").symlink_to(case / "secret.txt")

    def run(mode: str, policy=None, broker=None) -> None:
        case = root / mode
        setup(case)
        e = env.copy()
        if policy is not None:
            e["SA_POLICY_JSON"] = json.dumps({"permissions": {"fs": policy}})
        fds = []
        if broker is not None:
            fd = os.open(case / broker, os.O_RDONLY)
            os.lseek(fd, 3, os.SEEK_SET)
            fds.append(fd)
            e["SA_POLICY_READ_FDS"] = str(fd)
        try:
            r = subprocess.run(
                [str(exe), mode], cwd=case, env=e, pass_fds=tuple(fds),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, timeout=20)
            if r.returncode != 0:
                raise SystemExit(f"{mode}: rc={r.returncode}\n{r.stdout}")
            for line in r.stdout.splitlines():
                if not line.startswith("PASS "):
                    raise SystemExit(f"{mode}: unexpected line: {line}")
                print(line, flush=True)
        finally:
            for fd in fds:
                if os.lseek(fd, 0, os.SEEK_CUR) != 3:
                    raise SystemExit(f"{mode}: broker fd offset changed")
                os.close(fd)

    cases = [
        ("dir", {"mode": "allow-list", "read": ["data"]}, None),
        ("exact", {"mode": "allow-list", "read": ["approved.txt"]}, "approved.txt"),
        ("deny", {"mode": "deny"}, None),
        ("missing", None, None),
    ]
    for mode, policy, broker in cases:
        if o.only is None or o.only == mode:
            run(mode, policy, broker)
