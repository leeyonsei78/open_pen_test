from __future__ import annotations

"""Capture the local reproducibility environment without running an experiment."""

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(command: list[str]) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return {
            "command": command,
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}",
            "unknown_reason": "command_unavailable_or_failed",
        }


def git_commit() -> str | None:
    result = run(["git", "rev-parse", "HEAD"])
    return result["stdout"].strip() if result["returncode"] == 0 else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--models",
        default="llama3.1:8b,qwen2.5:14b",
        help="Comma-separated Ollama model tags to inspect.",
    )
    args = parser.parse_args()
    script = Path(__file__).resolve()
    models = [item.strip() for item in args.models.split(",") if item.strip()]
    try:
        import psutil  # type: ignore

        memory = {
            "total_bytes": psutil.virtual_memory().total,
            "available_bytes": psutil.virtual_memory().available,
        }
    except (ImportError, AttributeError):
        memory = {
            "total_bytes": None,
            "available_bytes": None,
            "unknown_reason": "psutil_unavailable",
        }

    docker_images = run(
        [
            "docker",
            "image",
            "ls",
            "--digests",
            "--format",
            "{{.Repository}}:{{.Tag}} {{.Digest}}",
        ]
    )
    nvidia = run(
        [
            "nvidia-smi",
            "--query-gpu=name,driver_version",
            "--format=csv,noheader",
        ]
    )
    ollama_models = {
        model: run(["ollama", "show", model, "--json"]) for model in models
    }
    result = {
        "schema_version": "v2-10seed-environment-v1",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "branch": "exp/multi-agent-protocol-v2",
        "git_commit": git_commit(),
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "python": {
            "version": sys.version,
            "executable": sys.executable,
        },
        "cpu": {
            "processor": platform.processor(),
            "logical_count": os.cpu_count(),
        },
        "ram": memory,
        "pip_freeze": run([sys.executable, "-m", "pip", "freeze"]),
        "docker": {
            "version": run(["docker", "--version"]),
            "images_with_digests": docker_images,
        },
        "ollama": {
            "version": run(["ollama", "--version"]),
            "models": ollama_models,
        },
        "gpu": {"nvidia_smi": nvidia},
        "metadata": {
            "script": script.relative_to(ROOT).as_posix(),
            "script_sha256": sha256_file(script),
            "command": "python -X utf8 " + " ".join(sys.argv),
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        json.dumps(
            {
                "output": str(args.output),
                "git_commit": result["git_commit"],
                "ollama_model_returncodes": {
                    model: value["returncode"]
                    for model, value in ollama_models.items()
                },
                "nvidia_returncode": nvidia["returncode"],
                "docker_returncode": docker_images["returncode"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
