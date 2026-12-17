#!/usr/bin/env python3
"""Create a deterministic Azure Functions deployment package."""

from __future__ import annotations

import argparse
import hashlib
import stat
import tempfile
import zipfile
from pathlib import Path


FIXED_TIMESTAMP = (2000, 1, 1, 0, 0, 0)
REQUIRED_ENTRIES = {
    "host.json",
    "worker.config.json",
}


def package_files(source: Path) -> list[Path]:
    if not source.is_dir():
        raise ValueError(f"publish directory is missing: {source}")
    files = sorted(
        path
        for path in source.rglob("*")
        if path.is_file()
    )
    for path in files:
        if path.is_symlink():
            raise ValueError(f"symlinks are forbidden in packages: {path}")
    relative = {path.relative_to(source).as_posix() for path in files}
    missing = sorted(REQUIRED_ENTRIES - relative)
    if missing:
        raise ValueError(
            "published Functions artifact is missing: " + ", ".join(missing)
        )
    if not any(name == "functions.metadata" for name in relative):
        raise ValueError("published Functions artifact lacks functions.metadata")
    return files


def build_package(source: Path, output: Path) -> str:
    files = package_files(source)
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        output,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
        strict_timestamps=True,
    ) as archive:
        for path in files:
            relative = path.relative_to(source).as_posix()
            data = path.read_bytes()
            entry = zipfile.ZipInfo(relative, FIXED_TIMESTAMP)
            entry.create_system = 3
            entry.external_attr = (
                stat.S_IFREG | 0o644
            ) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.flag_bits |= 0x800
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
    return hashlib.sha256(output.read_bytes()).hexdigest()


def self_test() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        source = root / "publish"
        source.mkdir()
        (source / "host.json").write_text("{}\n", encoding="utf-8")
        (source / "worker.config.json").write_text(
            "{}\n", encoding="utf-8"
        )
        (source / "functions.metadata").write_text(
            "[]\n", encoding="utf-8"
        )
        (source / "payload.dll").write_bytes(b"proof")
        first = root / "first.zip"
        second = root / "second.zip"
        assert build_package(source, first) == build_package(source, second)
        with zipfile.ZipFile(first) as archive:
            assert archive.namelist() == sorted(archive.namelist())
        try:
            (source / "functions.metadata").unlink()
            build_package(source, second)
        except ValueError:
            pass
        else:
            raise AssertionError("missing functions metadata was accepted")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--sha256", type=Path)
    parser.add_argument("--self-test", action="store_true")
    arguments = parser.parse_args()
    if arguments.self_test:
        self_test()
        print("Proof package helper: pass")
        return 0
    if arguments.source is None or arguments.output is None:
        parser.error("--source and --output are required")
    digest = build_package(
        arguments.source.resolve(),
        arguments.output.resolve(),
    )
    if arguments.sha256 is not None:
        arguments.sha256.parent.mkdir(parents=True, exist_ok=True)
        arguments.sha256.write_text(
            f"{digest}  {arguments.output.name}\n",
            encoding="utf-8",
        )
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
