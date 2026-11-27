"""Parses Nmap XML output into simple Python data structures."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Service:
    port: int
    protocol: str
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""

    @property
    def version_string(self) -> str:
        parts = [self.product, self.version, f"({self.extrainfo})" if self.extrainfo else ""]
        return " ".join(p for p in parts if p).strip() or "unknown"


@dataclass
class Host:
    address: str
    hostname: Optional[str] = None
    status: str = "unknown"
    services: List[Service] = field(default_factory=list)


@dataclass
class ScanResult:
    scanner_version: str = ""
    args: str = ""
    start_time: str = ""
    hosts: List[Host] = field(default_factory=list)


def parse_nmap_xml(xml_text: str) -> ScanResult:
    """Parse Nmap XML (as produced by `-oX`) into a ScanResult.

    Input is expected to be Nmap's own output; DOCTYPE/entity declarations are
    rejected as a precaution.
    """
    if "<!ENTITY" in xml_text:
        raise ValueError("Refusing to parse XML that declares entities.")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Not an Nmap XML document (missing <nmaprun>).")

    result = ScanResult(
        scanner_version=root.get("version", ""),
        args=root.get("args", ""),
        start_time=root.get("startstr", ""),
    )

    for host_el in root.findall("host"):
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address")
        status_el = host_el.find("status")
        hn_el = host_el.find("hostnames/hostname")
        host = Host(
            address=addr_el.get("addr", "") if addr_el is not None else "",
            hostname=hn_el.get("name") if hn_el is not None else None,
            status=status_el.get("state", "unknown") if status_el is not None else "unknown",
        )
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            svc_el = port_el.find("service")
            host.services.append(
                Service(
                    port=int(port_el.get("portid", "0")),
                    protocol=port_el.get("protocol", ""),
                    state=state_el.get("state", "") if state_el is not None else "",
                    name=svc_el.get("name", "") if svc_el is not None else "",
                    product=svc_el.get("product", "") if svc_el is not None else "",
                    version=svc_el.get("version", "") if svc_el is not None else "",
                    extrainfo=svc_el.get("extrainfo", "") if svc_el is not None else "",
                )
            )
        host.services.sort(key=lambda s: (s.protocol, s.port))
        result.hosts.append(host)
    return result
