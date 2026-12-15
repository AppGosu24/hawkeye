#!/usr/bin/env python3
"""HawkEye 실행 스크립트.

    python3 main.py samples/normal.log
    python3 main.py samples/attack_spray.log --html report.html

표준 라이브러리만 사용한다 (Python 3.11+).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hawkeye.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
