"""Command-line interface for vapt-automation-tool."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .parser import parse_nmap_xml
from .report import generate_markdown, save_report
from .scanner import ScanError, build_nmap_command, run_nmap
from .target import InvalidTargetError, validate_target

BANNER = (
    "Authorized use only: scan only systems you own or have written permission to test."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vapt-scan",
        description="Run an Nmap service/version scan against ONE authorized host and write a Markdown report.",
    )
    p.add_argument("target", help="Single IP address or hostname you are authorized to test")
    group = p.add_mutually_exclusive_group()
    group.add_argument("-p", "--ports", help="Ports to scan, e.g. 22,80,443 or 1-1024")
    group.add_argument("--top-ports", type=int, default=1000, help="Scan the N most common ports (default 1000)")
    p.add_argument("-T", "--timing", type=int, default=3, choices=range(0, 5), help="Nmap timing template 0-4 (default 3)")
    p.add_argument("-o", "--output-dir", default="reports", help="Directory for Markdown reports (default: reports/)")
    p.add_argument("--from-xml", metavar="FILE", help="Skip scanning and build a report from an existing Nmap XML file")
    p.add_argument("--i-am-authorized", action="store_true", help="Confirm you are authorized to scan the target (skips prompt)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        target = validate_target(args.target)
    except InvalidTargetError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    if args.from_xml:
        xml_text = Path(args.from_xml).read_text(encoding="utf-8")
    else:
        print(f"[i] {BANNER}")
        if not args.i_am_authorized:
            answer = input(f"Are you authorized to scan {target}? Type 'yes' to continue: ").strip().lower()
            if answer != "yes":
                print("[!] Aborted: authorization not confirmed.")
                return 1
        cmd = build_nmap_command(target, ports=args.ports, top_ports=None if args.ports else args.top_ports, timing=args.timing)
        print(f"[*] Running: {' '.join(cmd)}")
        try:
            xml_text = run_nmap(cmd)
        except ScanError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 3

    try:
        result = parse_nmap_xml(xml_text)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 4

    md = generate_markdown(result, target)
    path = save_report(md, target, Path(args.output_dir))
    print(f"[+] Report saved to {path}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
