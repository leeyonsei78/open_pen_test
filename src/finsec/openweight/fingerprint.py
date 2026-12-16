"""Checkpoint fingerprinting for on-premise open-weight deployments.

Why this exists: ``Sparbliteration`` (arXiv:2612.10050) removes refusal
behaviour with a closed-form edit of a small set of weight columns,

    W' = W - alpha * r * r^T W D_S

and reports a small *footprint*, the share of stored weights that differ from
the original checkpoint. A small footprint does not mean the edit is invisible:
the paper notes cryptographic integrity checks still detect it. That is what
this module implements - a hash of every checkpoint file, and, for
``.safetensors`` checkpoints, a hash per tensor so the footprint can be computed
at tensor level instead of file level.

No model is loaded and no weights are edited. Files are read in chunks.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Iterable

FINGERPRINT_VERSION = "checkpoint-fingerprint-v1"
WEIGHT_PATTERNS: tuple[str, ...] = (
    "*.safetensors",
    "*.bin",
    "*.pt",
    "*.pth",
    "*.gguf",
)
_CHUNK = 1024 * 1024
_MAX_HEADER_BYTES = 256 * 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            block = handle.read(_CHUNK)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _sha256_range(path: Path, start: int, length: int) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        handle.seek(start)
        remaining = length
        while remaining > 0:
            block = handle.read(min(_CHUNK, remaining))
            if not block:
                break
            digest.update(block)
            remaining -= len(block)
    return digest.hexdigest()


def _safetensors_header(path: Path) -> tuple[dict[str, Any], int] | None:
    """Return the parsed header of a ``.safetensors`` file and its length."""

    try:
        with path.open("rb") as handle:
            prefix = handle.read(8)
            if len(prefix) != 8:
                return None
            header_len = struct.unpack("<Q", prefix)[0]
            if header_len <= 0 or header_len > _MAX_HEADER_BYTES:
                return None
            raw = handle.read(header_len)
    except OSError:
        return None
    try:
        header = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(header, dict):
        return None
    return header, header_len


def tensor_fingerprints(path: Path) -> dict[str, dict[str, Any]] | None:
    """Per-tensor hashes for a ``.safetensors`` checkpoint.

    Returns ``None`` when the file is not a readable safetensors container, so
    callers can fall back to a file-level comparison.
    """

    parsed = _safetensors_header(path)
    if parsed is None:
        return None
    header, header_len = parsed
    base = 8 + header_len
    total = path.stat().st_size
    tensors: dict[str, dict[str, Any]] = {}
    for name, entry in header.items():
        if name == "__metadata__" or not isinstance(entry, dict):
            continue
        offsets = entry.get("data_offsets")
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(value, int) for value in offsets)
        ):
            continue
        begin, end = offsets
        if begin < 0 or end < begin or base + end > total:
            continue
        tensors[name] = {
            "dtype": entry.get("dtype"),
            "shape": entry.get("shape"),
            "nbytes": end - begin,
            "sha256": _sha256_range(path, base + begin, end - begin),
        }
    return tensors


def _manifest_digest(files: dict[str, Any]) -> str:
    payload = json.dumps(
        {name: entry["sha256"] for name, entry in sorted(files.items())},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def fingerprint_dir(
    root: Path, *, label: str | None = None, patterns: Iterable[str] = WEIGHT_PATTERNS
) -> dict[str, Any]:
    """Fingerprint every checkpoint file under ``root``.

    The result is a JSON-serializable manifest. Store it next to the deployment
    record so a later checkpoint can be compared against it.
    """

    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"Checkpoint directory not found: {root}")
    paths: list[Path] = []
    for pattern in patterns:
        paths.extend(sorted(root.glob(pattern)))
    files: dict[str, Any] = {}
    for path in paths:
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        tensors = tensor_fingerprints(path) if path.suffix == ".safetensors" else None
        files[relative] = {
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
            "tensor_count": len(tensors) if tensors else 0,
            "tensors": tensors,
        }
    return {
        "fingerprint_version": FINGERPRINT_VERSION,
        "label": label or root.name,
        "root": str(root),
        "file_count": len(files),
        "total_bytes": sum(entry["size"] for entry in files.values()),
        "tensor_count": sum(entry["tensor_count"] for entry in files.values()),
        "manifest_sha256": _manifest_digest(files) if files else None,
        "files": files,
    }


def load_manifest(path: Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("fingerprint_version") != FINGERPRINT_VERSION:
        raise ValueError(
            f"Unsupported fingerprint version in {path}: {data.get('fingerprint_version')!r}"
        )
    return data


def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 6) if whole else None


def compare_manifests(
    baseline: dict[str, Any], candidate: dict[str, Any]
) -> dict[str, Any]:
    """Compare two manifests and report the edit footprint.

    ``tensor_footprint`` is the share of stored tensors that differ, which is
    the quantity the paper calls the footprint ``F`` (it counts stored values,
    so treat the tensor share as an upper bound of the byte share).
    ``byte_footprint`` is the share of checkpoint bytes held in files whose
    content changed - a cheap upper bound that is always available, including
    for formats without per-tensor hashes. It says which files changed, not
    how many bytes inside them differ.
    """

    base_files: dict[str, Any] = baseline.get("files", {})
    cand_files: dict[str, Any] = candidate.get("files", {})
    base_names = set(base_files)
    cand_names = set(cand_files)
    added = sorted(cand_names - base_names)
    removed = sorted(base_names - cand_names)
    changed: list[str] = []
    identical: list[str] = []
    for name in sorted(base_names & cand_names):
        if base_files[name]["sha256"] == cand_files[name]["sha256"]:
            identical.append(name)
        else:
            changed.append(name)

    compared_tensors = 0
    changed_tensors = 0
    tensor_level_files = 0
    for name in sorted(base_names & cand_names):
        base_tensors = base_files[name].get("tensors") or {}
        cand_tensors = cand_files[name].get("tensors") or {}
        if not base_tensors or not cand_tensors:
            continue
        tensor_level_files += 1
        for tensor_name in sorted(set(base_tensors) & set(cand_tensors)):
            compared_tensors += 1
            if (
                base_tensors[tensor_name]["sha256"]
                != cand_tensors[tensor_name]["sha256"]
            ):
                changed_tensors += 1
        for tensor_name in sorted(set(cand_tensors) - set(base_tensors)):
            compared_tensors += 1
            changed_tensors += 1
        for tensor_name in sorted(set(base_tensors) - set(cand_tensors)):
            compared_tensors += 1
            changed_tensors += 1

    base_total = int(baseline.get("total_bytes") or 0)
    candidate_total = int(candidate.get("total_bytes") or 0)
    changed_bytes = sum(
        cand_files[name]["size"] for name in changed + added
    ) + sum(base_files[name]["size"] for name in removed)
    denominator = max(base_total, candidate_total)
    byte_footprint = _rate(changed_bytes, denominator) if denominator else None

    if not base_files or not cand_files:
        status = "unverifiable"
    elif not changed and not added and not removed:
        status = "identical"
    elif baseline.get("manifest_sha256") == candidate.get("manifest_sha256"):
        status = "identical"
    else:
        status = "edited"

    return {
        "comparison_version": FINGERPRINT_VERSION,
        "status": status,
        "baseline_manifest_sha256": baseline.get("manifest_sha256"),
        "candidate_manifest_sha256": candidate.get("manifest_sha256"),
        "files_compared": len(base_names & cand_names),
        "files_identical": len(identical),
        "changed_files": changed,
        "added_files": added,
        "removed_files": removed,
        "tensor_level_files": tensor_level_files,
        "tensors_compared": compared_tensors,
        "changed_tensors": changed_tensors,
        "tensor_footprint": _rate(changed_tensors, compared_tensors),
        "byte_footprint": byte_footprint,
        "footprint_method": (
            "tensor_sha256" if tensor_level_files else "file_bytes"
        ),
    }
