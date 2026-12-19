#!/usr/bin/env python3
"""
Horus-Intel: On-Demand Multi-Domain Cyber Threat Intelligence Platform
======================================================================
Executable CLI entrypoint delegating to `cloud_sentinel.main` while keeping
existing `cloud_sentinel` imports and scripts 100% backward-compatible.
"""

from __future__ import annotations

import sys
from typing import Optional, Sequence

from cloud_sentinel import main as _dispatch_main


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Invoke the Horus-Intel CLI."""
    return _dispatch_main(argv)


if __name__ == "__main__":
    sys.exit(main())
