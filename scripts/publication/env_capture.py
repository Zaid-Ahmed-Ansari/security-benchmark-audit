"""Capture hardware, software, and model provenance."""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import subprocess
import sys


def command(args: list[str]) -> str | None:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=15)
        return p.stdout.strip() if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def capture() -> dict:
    packages = {}
    for d in importlib.metadata.distributions():
        name = d.metadata.get("Name")
        if name:
            packages[name] = d.version
    memory = None
    try:
        memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        pass
    gpu = command([
        "nvidia-smi",
        "--query-gpu=name,memory.total,driver_version",
        "--format=csv,noheader",
    ])
    return {
        "python": sys.version,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or command(["sysctl", "-n", "machdep.cpu.brand_string"]),
        "cpu_count": os.cpu_count(),
        "memory_bytes": memory,
        "nvidia_smi": gpu,
        "colab_release": os.environ.get("COLAB_RELEASE_TAG"),
        "colab_gpu": os.environ.get("COLAB_GPU"),
        "runtime_hostname": platform.node(),
        "packages": dict(sorted(packages.items(), key=lambda x: x[0].lower())),
    }


if __name__ == "__main__":
    print(json.dumps(capture(), indent=2))
