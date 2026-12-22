from __future__ import annotations

"""Regenerate the v2_10seed raw-byte SHA-256 manifests."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--v2-dir", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    v2_dir = args.v2_dir.resolve()
    excluded = {
        "results/v2_10seed/finishing_progress.log",
        "results/v2_10seed/SHA256SUMS.txt",
        "results/v2_10seed/artifact_hashes.json",
    }
    paths: dict[str, Path] = {}
    for path in v2_dir.rglob("*"):
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            if relative not in excluded:
                paths[relative] = path
    docs = (
        root / "docs/PAPER_EVIDENCE_10SEED.md",
        root / "docs/PREREG_CONFIRMATORY_LOCAL_LLM.md",
    )
    monitor = root / "scripts/monitor_b_run.ps1"
    for doc in docs:
        if doc.exists():
            paths[doc.relative_to(root).as_posix()] = doc
    if monitor.exists():
        paths[monitor.relative_to(root).as_posix()] = monitor
    for pattern in ("*.py", "*.ps1"):
        for path in (root / "scripts/analysis").glob(pattern):
            paths[path.relative_to(root).as_posix()] = path

    records = [
        {
            "path": relative,
            "size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
        for relative, path in sorted(paths.items())
    ]
    manifest = {
        "schema_version": "v2-10seed-artifact-hashes-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": "SHA-256",
        "byte_mode": "raw filesystem bytes",
        "excluded": sorted(excluded),
        "files": records,
    }
    artifact_path = v2_dir / "artifact_hashes.json"
    sums_path = v2_dir / "SHA256SUMS.txt"
    artifact_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    with sums_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("# SHA-256 raw-byte seal for v2_10seed artifacts\n")
        handle.write(
            "# Excluded: finishing_progress.log, SHA256SUMS.txt, artifact_hashes.json\n"
        )
        for record in records:
            handle.write(f"{record['sha256']}  {record['path']}\n")

    failures = []
    for record in records:
        path = root / record["path"]
        if (
            path.stat().st_size != record["size_bytes"]
            or sha256_file(path) != record["sha256"]
        ):
            failures.append(record["path"])
    print(
        json.dumps(
            {
                "file_count": len(records),
                "total_bytes": sum(record["size_bytes"] for record in records),
                "failed": failures,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
