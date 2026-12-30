#!/usr/bin/env python3
"""Offline acceptance checks for reprodiff. See the audit of 53b652f.

From a reprodiff checkout, use Python 3.9+ with its lzma module.
    cargo build --locked -p reprodiff-cli --release
    python3 scripts/reprodiff_checks.py --bin target/release/reprodiff

The chosen binary is invoked only for diff and inspect. Input artifacts are
read as data. All generated inputs live inside a temporary directory. No Git
operations, installs, network access or edits to the checkout are needed.
Exit 1 indicates unmet expectations, 2 indicates missing prerequisites.
"""
import argparse
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import warnings
import zipfile


def tar(data=b"", *, name="run", mtime=100, target=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as f:
        info = tarfile.TarInfo(name)
        info.mtime = mtime
        if target is not None:
            info.type = tarfile.SYMTYPE
            info.linkname = target
        info.size = len(data)
        f.addfile(info, io.BytesIO(data))
    return out.getvalue()


def archive(data, *, comment=b"", repeat=False, method=zipfile.ZIP_STORED):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as f:
        info = zipfile.ZipInfo("run")
        info.comment = comment
        f.writestr(info, data, compress_type=method)
        if repeat:
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name.*")
                f.writestr(zipfile.ZipInfo("run"), b"last")
    raw = out.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as f:
        actual = [f.read(i) for i in f.infolist()]
        if actual != ([data, b"last"] if repeat else [data]):
            raise ValueError("ZIP round-trip failed in Python")
    return raw


def zstd_pair(magic):
    # Standard Zstandard frames produced with zstd 1.5.7. An empty, skippable
    # metadata frame sits between the two data frames (RFC 8878 section 3.1.2).
    # zstd -dc independently returned sharedalpha and sharedbravo for all 16.
    prefix = bytes.fromhex("28b52ffd0458310000736861726564a638e78a")
    marker = magic.to_bytes(4, "little") + bytes(4)
    return tuple(prefix + marker + bytes.fromhex(tail) for tail in (
        "28b52ffd0458290000616c7068614858da1d",
        "28b52ffd0458290000627261766f2e855aea",
    ))


class Checks:
    def __init__(self, binary, scratch):
        self.binary, self.scratch = binary, scratch
        self.failed = self.passed = self.skipped = 0

    def check(self, label, good, details):
        self.passed += int(good)
        self.failed += int(not good)
        print(f"{'PASS' if good else 'FAIL'}  {label}  |  {details}")

    def invoke(self, *args):
        p = subprocess.run([str(self.binary), *map(str, args), "--format", "json"],
                           cwd=self.scratch, capture_output=True, timeout=20)
        if p.returncode not in (0, 1):
            raise RuntimeError(f"Unexpected exit {p.returncode}: {p.stderr[:250]!r}")
        return p.returncode, json.loads(p.stdout)

    def diff(self, left, right, *options):
        if isinstance(left, bytes):
            (self.scratch / "first").write_bytes(left)
            (self.scratch / "second").write_bytes(right)
            left, right = "first", "second"
        code, result = self.invoke("diff", left, right, *options)
        return code, result["root"]["status"], set(result["root_causes"])

    def expect(self, label, left, right, *options, code=1, require=(), exclude=(), status=None):
        got, state, causes = self.diff(left, right, *options)
        good = (got == code and set(require).issubset(causes)
                and not set(exclude).intersection(causes)
                and (status is None or state == status))
        detail = f"exit {got} (want {code}), {state}, {','.join(sorted(causes)) or 'no causes'}"
        self.check(label, good, detail)


def run(c, root):
    pair = root / "fixtures/pairs/path-leak-build-id-elf"
    el, er = [(pair / side / "prog").read_bytes() for side in ("left", "right")]
    jl, jr = b'{"a":1,"b":2}', b'{"b":2,"a":1}'
    content = ("CONTENT_DIFF",)
    elf = ("PATH_LEAK", "BUILD_ID_OR_UUID_DIFF", "CONTENT_DIFF")
    noise = "--ignore-noise"
    change = "--fail-on=content"
    gl, gr = [gzip.compress(data, mtime=t) for data, t in [(b"one", 1), (b"two", 2)]]

    print("Controls")
    c.expect("C01 equal inputs", jl, jl, code=0, status="identical")
    c.expect("C02 direct JSON order", jl, jr, noise, code=0)
    c.expect("C03 header-only gzip", gl, gzip.compress(b"one", mtime=2), noise, code=0)
    c.expect("C04 changed gzip", gl, gr, noise, require=content)
    c.expect("C05 gzip stopped by byte limit", gl, gr, noise, "--max-bytes=1")
    c.expect("C06 direct ELF pair", el, er, "--fail-on=path-leak", require=elf)
    c.expect("C07 changed TAR text + time", tar(b"old"), tar(b"new", mtime=101),
             noise, require=content)
    c.expect("C08 changed TAR link alone", tar(target="v1"), tar(target="v2"),
             change, require=content)
    c.expect("C09 time-only TAR", tar(b"same"), tar(b"same", mtime=101), noise, code=0)

    print("\nAdditional acceptance checks")
    c.expect("A1 duplicate ZIP name", archive(b"AAA", repeat=True),
             archive(b"BBB", repeat=True), status="modified")
    c.expect("A1 ZIP member comment", archive(b"same", comment=b"A"),
             archive(b"same", comment=b"B"))
    c.expect("A1 TAR padding", tar(b"same"), tar(b"same") + bytes(512))
    for tag, wrap in (("TAR", tar), ("ZIP", archive)):
        c.expect(f"A2 {tag} ELF findings", wrap(el), wrap(er), "--fail-on=path-leak",
                 require=elf)
        c.expect(f"A2 {tag} ELF content gate", wrap(el), wrap(er), change, require=content)
        c.expect(f"A2 {tag} JSON order", wrap(jl), wrap(jr), noise, code=0)
    failed = []
    for magic in range(0x184D2A50, 0x184D2A60):
        left, right = zstd_pair(magic)
        missed = False
        for policy in (noise, change):
            code, _, causes = c.diff(left, right, policy)
            if code != 1 or "CONTENT_DIFF" not in causes:
                missed = True
        if missed:
            failed.append(hex(magic))
    c.check("A3 Zstandard skippable frame matrix", not failed,
            f"{len(failed)} of 16 missed" + (f" ({failed[0]} to {failed[-1]})" if failed else ""))
    c.expect("A4 TAR link + time", tar(target="v1"), tar(target="v2", mtime=101),
             noise, require=content)
    c.expect("A4 TAR text named formatting.txt + time",
             tar(b"old", name="formatting.txt"), tar(b"new", name="formatting.txt", mtime=101),
             change, require=content)
    if os.name == "posix":
        a, b = c.scratch / "a", c.scratch / "b"
        a.mkdir()
        b.mkdir()
        x, y = a / "run", b / "run"
        for path, mode in ((x, 0o644), (y, 0o755)):
            path.write_bytes(b"target")
            path.chmod(mode)
        c.expect("A5 file mode", x, y, require=("METADATA_DRIFT",), exclude=content)
        c.expect("A5 directory mode only", a, b, noise, code=0)
        y.write_bytes(b"different")
        c.expect("A5 directory mode + content", a, b, require=("METADATA_DRIFT", "CONTENT_DIFF"))
        y.unlink()
        y.symlink_to("target")
        c.expect("A5 file vs symlink", x, y, status="type-changed")
        c.expect("A4 directory file vs symlink", a, b, noise, require=content)
    else:
        c.skipped += 5
        print("SKIP  Five POSIX file mode and symbolic link checks")
    for method in (zipfile.ZIP_DEFLATED, zipfile.ZIP_LZMA):
        source = c.scratch / "example.zip"
        source.write_bytes(archive(b"abc" * 100, method=method))
        code, facts = c.invoke("inspect", source)
        ids = [h["id"] for h in facts["hazards"]]
        decoded = any("300 bytes" in line for line in facts["summary"])
        c.check(("B1 inspect ZIP method 14" if method == 14 else "C10 inspect ZIP method 8"), code == 0 and decoded and "malformed" not in ids,
                f"300 bytes decoded={decoded}, hazards={ids}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("target/release/reprodiff"))
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    opts = parser.parse_args()
    if not opts.bin.is_file() or not (opts.repo / "fixtures/pairs/path-leak-build-id-elf/left/prog").is_file():
        parser.error("Give --bin and --repo or run from a built reprodiff checkout")
    with tempfile.TemporaryDirectory(prefix="reprodiff-checks-") as tmp:
        checks = Checks(opts.bin.resolve(), Path(tmp))
        run(checks, opts.repo.resolve())
        print(f"\n{checks.passed} passed, {checks.failed} failed, {checks.skipped} skipped")
        return int(checks.failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
