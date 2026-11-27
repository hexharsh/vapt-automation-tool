#!/usr/bin/env python3
"""Entry point: python vapt_scan.py <target> [options]"""

import sys

from vapt_automation.cli import main

if __name__ == "__main__":
    sys.exit(main())
