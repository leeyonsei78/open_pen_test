from __future__ import annotations

"""Gzip raw JSONL and progress/monitor evidence without deleting originals."""

import argparse
import gzip
import hashlib
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def selected(path: Path) -> bool:
    lower = path.name.lower()
    if path.suffix.lower() == ".gz":
        return False
    if path.suffix.lower() == ".jsonl":
        return True
    if lower == "finishing_progress.log":
        return True
    if "progress" in lower or "monitor" in lower:
        return True
    if "analysis_logs" in path.parts:
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--max-compressed-bytes", type=int, default=50 * 1024 * 1024)
    args = parser.parse_args()
    root = args.root.resolve()
    output_dir = args.output_dir.resolve()
    manifest_path = args.manifest.resolve()
    files = sorted(
        path
        for path in root.rglob("*")
        if path.is_file()
        and output_dir not in path.parents
        and selected(path)
    )
    records: list[dict[str, Any]] = []
    for source in files:
        relative = source.relative_to(root)
        target = output_dir / (str(relative) + ".gz")
        target.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as source_handle, target.open("wb") as raw_target:
            target_handle = gzip.GzipFile(
                filename=str(target),
                mode="wb",
                fileobj=raw_target,
                compresslevel=9,
                mtime=0,
            )
            shutil.copyfileobj(source_handle, target_handle)
            target_handle.close()
        decompressed_hash = hashlib.sha256()
        with gzip.open(target, "rb") as check_handle:
            for chunk in iter(lambda: check_handle.read(1024 * 1024), b""):
                decompressed_hash.update(chunk)
        source_hash = sha256_file(source)
        check_hash = decompressed_hash.hexdigest()
        compressed_size = target.stat().st_size
        records.append(
            {
                "source": relative.as_posix(),
                "archive": target.relative_to(root).as_posix(),
                "source_size_bytes": source.stat().st_size,
                "compressed_size_bytes": compressed_size,
                "source_sha256": source_hash,
                "decompressed_sha256": check_hash,
                "round_trip_match": source_hash == check_hash,
                "under_50mb": compressed_size <= args.max_compressed_bytes,
                "archive_sha256": sha256_file(target),
            }
        )
    result = {
        "schema_version": "v2-10seed-raw-archive-v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "root": root.name,
        "output_dir": output_dir.relative_to(root).as_posix(),
        "max_compressed_bytes": args.max_compressed_bytes,
        "files": records,
        "all_round_trip_match": all(row["round_trip_match"] for row in records),
        "all_under_50mb": all(row["under_50mb"] for row in records),
        "over_limit": [
            row["archive"]
            for row in records
            if not row["under_50mb"]
        ],
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        json.dumps(
            {
                "files": len(records),
                "all_round_trip_match": result["all_round_trip_match"],
                "all_under_50mb": result["all_under_50mb"],
                "over_limit": result["over_limit"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if result["all_round_trip_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
