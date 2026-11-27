"""Simple, transparent heuristics that flag services worth reviewing.

These are review hints, not vulnerability findings. Every hint must be manually
validated before it appears in a report as a finding.
"""

from __future__ import annotations

from typing import List, Tuple

from .parser import Service

CLEARTEXT_SERVICES = {
    "ftp": "Cleartext file transfer; consider SFTP/FTPS.",
    "telnet": "Cleartext remote login; replace with SSH.",
    "http": "Unencrypted HTTP; confirm whether HTTPS is enforced.",
    "pop3": "Cleartext mail retrieval; use POP3S.",
    "imap": "Cleartext mail retrieval; use IMAPS.",
    "smtp": "Check for STARTTLS and open relay.",
    "vnc": "Remote desktop; verify strong authentication and encryption.",
    "rlogin": "Legacy r-service; disable.",
    "rsh": "Legacy r-service; disable.",
    "exec": "Legacy r-service; disable.",
}

SENSITIVE_PORTS = {
    445: "SMB exposed; verify patch level and restrict access.",
    139: "NetBIOS/SMB exposed; verify necessity.",
    3389: "RDP exposed; enforce NLA and restrict access.",
    3306: "MySQL exposed; restrict to application hosts.",
    5432: "PostgreSQL exposed; restrict to application hosts.",
    6379: "Redis exposed; ensure authentication is enabled.",
    27017: "MongoDB exposed; ensure authentication is enabled.",
    1433: "MSSQL exposed; restrict access.",
}


def review_hints(service: Service) -> List[Tuple[str, str]]:
    """Return a list of (level, message) review hints for a service."""
    hints: List[Tuple[str, str]] = []
    name = (service.name or "").lower()
    if name in CLEARTEXT_SERVICES:
        hints.append(("Review", CLEARTEXT_SERVICES[name]))
    if service.port in SENSITIVE_PORTS:
        hints.append(("Review", SENSITIVE_PORTS[service.port]))
    if service.version_string == "unknown":
        hints.append(("Info", "Version not identified; verify manually."))
    return hints
