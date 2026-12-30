"""Build the five unpublished crates from their tarballs without a registry upload."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="reprodiff-packages-") as tmp:
        scratch = Path(tmp)
        vendor = scratch / "vendor"
        config = scratch / "config.toml"
        target = scratch / "target"

        def cargo(*args, output=None):
            subprocess.run(
                ["cargo", *args], cwd=root, check=True, stdout=output,
                env={**os.environ, "CARGO_TARGET_DIR": str(target)},
            )

        # Give Cargo a private directory source containing the locked dependencies.
        with config.open("wb") as stream:
            cargo("vendor", "--locked", str(vendor), output=stream)

        # A verified package supplies the next crate's versioned dependency.
        # Only the contents unpacked by Cargo enter the directory source.
        for part in ("core", "formats", "classify", "report", "cli"):
            package = f"reprodiff-{part}"
            cargo("--config", str(config), "package", "--offline", "--locked", "-p", package)
            archive, = (target / "package").glob(f"{package}-*.crate")
            unpacked = archive.with_suffix("")
            dest = vendor / unpacked.name
            shutil.copytree(unpacked, dest)
            checksums = {
                p.relative_to(dest).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in dest.rglob("*") if p.is_file()
            }
            (dest / ".cargo-checksum.json").write_text(
                json.dumps({"files": checksums, "package": None}), encoding="utf-8"
            )


if __name__ == "__main__":
    main()
