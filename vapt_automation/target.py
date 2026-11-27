"""Target validation. Rejects anything that is not a single IP address or hostname."""

from __future__ import annotations

import ipaddress
import re

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


class InvalidTargetError(ValueError):
    """Raised when a target is not a valid single IP address or hostname."""


def validate_target(target: str) -> str:
    """Return the normalized target, or raise InvalidTargetError.

    Only a single host is accepted. CIDR ranges, wildcards, lists, and anything
    containing shell metacharacters or option-like prefixes are rejected so the
    value cannot alter the Nmap command line.
    """
    if not isinstance(target, str):
        raise InvalidTargetError("Target must be a string.")
    target = target.strip()
    if not target:
        raise InvalidTargetError("Target is empty.")
    if target.startswith("-"):
        raise InvalidTargetError("Target must not start with '-'.")

    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass

    if _HOSTNAME_RE.match(target) and not target.replace(".", "").isdigit():
        return target.rstrip(".").lower()

    raise InvalidTargetError(
        f"'{target}' is not a valid single IP address or hostname "
        "(ranges and lists are intentionally not supported)."
    )
