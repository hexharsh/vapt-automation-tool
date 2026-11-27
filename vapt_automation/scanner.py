"""Runs a non-intrusive Nmap service/version scan and returns XML output."""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import List, Optional

from .target import validate_target

_PORTS_RE = re.compile(r"^[0-9,\-]{1,200}$")


class ScanError(RuntimeError):
    """Raised when Nmap is missing or the scan fails."""


def build_nmap_command(
    target: str,
    ports: Optional[str] = None,
    top_ports: Optional[int] = None,
    timing: int = 3,
) -> List[str]:
    """Build the Nmap argument list.

    The scan is limited to TCP connect (-sT) plus service/version detection
    (-sV). No NSE exploit/brute/dos scripts are ever added. Arguments are
    returned as a list and executed without a shell.
    """
    target = validate_target(target)
    if timing not in range(0, 5):
        raise ValueError("Timing template must be between 0 and 4 (T5 is not allowed).")

    cmd = ["nmap", "-sT", "-sV", "-Pn", f"-T{timing}", "--open", "-oX", "-"]
    if ports:
        if not _PORTS_RE.match(ports):
            raise ValueError("Ports must look like '22,80,443' or '1-1024'.")
        cmd += ["-p", ports]
    elif top_ports:
        if not 1 <= int(top_ports) <= 65535:
            raise ValueError("top_ports must be between 1 and 65535.")
        cmd += ["--top-ports", str(int(top_ports))]
    cmd += ["--", target]
    return cmd


def run_nmap(cmd: List[str], timeout: int = 900) -> str:
    """Execute Nmap and return its XML output as a string."""
    if shutil.which("nmap") is None:
        raise ScanError("Nmap is not installed or not on PATH. See README for installation.")
    try:
        proc = subprocess.run(  # noqa: S603 - list args, no shell
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"Nmap timed out after {timeout} seconds.") from exc
    if proc.returncode != 0:
        raise ScanError(f"Nmap exited with code {proc.returncode}: {proc.stderr.strip()}")
    return proc.stdout
