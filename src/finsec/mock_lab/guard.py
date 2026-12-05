from __future__ import annotations

import os
from pathlib import Path


def is_container() -> bool:
    """Return True when running inside a Docker/Kubernetes container."""

    if os.environ.get("FINSEC_CONTAINER") == "1":
        return True
    if Path("/.dockerenv").exists():
        return True
    cgroup = Path("/proc/1/cgroup")
    if cgroup.exists():
        try:
            content = cgroup.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return False
        return "docker" in content or "kubepods" in content or "containerd" in content
    return False


def require_container() -> None:
    """Refuse to run the mock attack lab outside an isolated container."""

    if is_container():
        return
    raise RuntimeError(
        "The mock attack lab is Docker-only. Run it with "
        "`docker compose run --rm mock-ai-lab`. "
        "Set FINSEC_CONTAINER=1 only inside a container."
    )
